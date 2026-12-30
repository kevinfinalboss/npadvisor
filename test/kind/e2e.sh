#!/usr/bin/env bash
# End-to-end test on a kind cluster (kindnet enforces NetworkPolicy):
#   1. record the demo app's traffic with the conntrack agents
#   2. generate policies and check the simulator says nothing breaks
#   3. apply them and check, for real, that observed traffic still flows
#      and that unobserved paths are blocked (A/B against no policies)
#   4. remove one needed policy and check that the test notices
#
# Env: CLUSTER (default npadvisor-e2e), KEEP=1 to keep the cluster,
#      RECORD=60s recording length.
set -euo pipefail

CLUSTER=${CLUSTER:-npadvisor-e2e}
RECORD=${RECORD:-60s}
CTX="kind-$CLUSTER"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
BIN="$ROOT/bin/npadvisor"
K="kubectl --context $CTX"
PREV_CTX=$(kubectl config current-context 2>/dev/null || true)

log()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*"; exit 1; }
pass() { printf '\033[32mok: %s\033[0m\n' "$*"; }

cleanup() {
  [ -n "$PREV_CTX" ] && kubectl config use-context "$PREV_CTX" >/dev/null 2>&1 || true
  if [ "${KEEP:-0}" != 1 ]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

log "build"
make -C "$ROOT" build >/dev/null
docker build -q -t npadvisor:e2e "$ROOT" >/dev/null

log "cluster"
kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --config "$ROOT/test/kind/cluster.yaml"
[ -n "$PREV_CTX" ] && kubectl config use-context "$PREV_CTX" >/dev/null 2>&1 || true
kind load docker-image npadvisor:e2e --name "$CLUSTER" >/dev/null
$K apply -f "$ROOT/test/kind/demo.yaml" >/dev/null
$K -n demo rollout status deploy --timeout=300s >/dev/null
$K create namespace other --dry-run=client -o yaml | $K apply -f - >/dev/null

# Each tier (client -> web -> api -> redis) logs "ok"/"FAIL" once a second for
# its call to the next one. A broken edge fails every call, but a single
# miss can be a pod's listener restarting between requests, so a tier
# counts as healthy with calls that succeeded and at most one FAIL.
chain_healthy() { # $1: window in seconds
  local d logs ok bad healthy=0
  for d in client web api; do
    logs=$($K -n demo logs -l "app.kubernetes.io/name=$d" --since="${1}s" --tail=-1 2>/dev/null || true)
    ok=$(grep -c ' ok$' <<<"$logs" || true)
    bad=$(grep -c FAIL <<<"$logs" || true)
    if [ "$ok" -eq 0 ] || [ "$bad" -gt 1 ]; then
      healthy=1
      printf '%s: %s ok, %s FAIL in the last %ss\n' "$d" "$ok" "$bad" "$1" >&2
      tail -n 8 <<<"$logs" | sed 's/^/    /' >&2
    fi
  done
  return $healthy
}
sleep 10
chain_healthy 10 || fail "demo app unhealthy before the test"

# npadvisor runs with the documented permissions only, not as cluster-admin.
limited_kubeconfig() { # $1: service account, $2...: cluster roles; prints the kubeconfig's path
  local sa=$1 role cfg="$WORK/$1.kubeconfig"
  shift
  $K -n default create serviceaccount "$sa" --dry-run=client -o yaml | $K apply -f - >/dev/null
  for role in "$@"; do
    $K create clusterrolebinding "$sa-$role" --clusterrole="$role" --serviceaccount="default:$sa" \
      --dry-run=client -o yaml | $K apply -f - >/dev/null
  done
  (umask 077 && $K config view --minify --flatten >"$cfg")
  kubectl --kubeconfig "$cfg" config set-credentials limited --token="$($K -n default create token "$sa")" >/dev/null
  kubectl --kubeconfig "$cfg" config set-context "$CTX" --user=limited >/dev/null
  echo "$cfg"
}
$K apply -f "$ROOT/examples/rbac/npadvisor.yaml" >/dev/null
RECORDER=$(limited_kubeconfig recorder npadvisor-record npadvisor-conntrack)
AUDITOR=$(limited_kubeconfig auditor npadvisor-live)
[ "$(kubectl --kubeconfig "$RECORDER" auth can-i get secrets -A 2>/dev/null)" = no ] || fail "the test's kubeconfig isn't limited"

log "record ($RECORD, conntrack)"
"$BIN" record --kubeconfig "$RECORDER" --source conntrack --agent-image npadvisor:e2e \
  --duration "$RECORD" -o "$WORK/flows.json" 2>&1 | tee "$WORK/record.log"
grep -q '^warning:' "$WORK/record.log" && fail "record warned: is examples/rbac/npadvisor.yaml missing a permission?"
pass "recorded with the permissions in examples/rbac/npadvisor.yaml"
for _ in $(seq 60); do
  $K get ns -l app.kubernetes.io/managed-by=npadvisor -o name | grep -q . || break
  sleep 2
done
$K get ns -l app.kubernetes.io/managed-by=npadvisor -o name | grep -q . && fail "agent namespace left behind"
pass "agent namespace removed"
for edge in "client web 8080" "web api 9000" "api redis 6379"; do
  set -- $edge
  python3 - "$WORK/flows.json" "$1" "$2" "$3" <<'PY' || fail "edge $1 -> $2:$3 not recorded"
import json, sys
r = json.load(open(sys.argv[1]))
src, dst, port = sys.argv[2], sys.argv[3], int(sys.argv[4])
ok = any(f["src"].get("workload") == src and f["dst"].get("workload") == dst and f["port"] == port
         and f["src"].get("workloadKind") == "Deployment" for f in r["flows"])
sys.exit(0 if ok else 1)
PY
  pass "recorded $1 -> $2:$3 (Service resolved to pod port, workload resolved)"
done

log "generate + simulate"
"$BIN" generate -f "$WORK/flows.json" -n demo > "$WORK/policies.yaml"
"$BIN" simulate -f "$WORK/flows.json" -p "$WORK/policies.yaml" --fail-on-block \
  || fail "simulator says the generated policies block observed traffic"
pass "simulator: generated policies allow every observed flow"

probe() { # prints one line per target: REACHABLE or blocked
  local web api redis
  web=$($K -n demo get pod -l app.kubernetes.io/name=web -o jsonpath='{.items[0].status.podIP}')
  api=$($K -n demo get pod -l app.kubernetes.io/name=api -o jsonpath='{.items[0].status.podIP}')
  redis=$($K -n demo get pod -l app.kubernetes.io/name=redis -o jsonpath='{.items[0].status.podIP}')
  $K -n other delete pod probe --now --ignore-not-found >/dev/null
  $K -n other run probe --image=busybox:1.36 --restart=Never --command -- sh -c \
    "for t in $web:8080 $api:9000 $redis:6379; do if nc -z -w 3 \${t%:*} \${t#*:}; then echo REACHABLE; else echo blocked; fi; done" >/dev/null
  $K -n other wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe --timeout=90s >/dev/null
  $K -n other logs probe
  $K -n demo exec deploy/client -- sh -c "if nc -z -w 3 $redis 6379; then echo REACHABLE; else echo blocked; fi"
}

log "A: no policies"
$K -n demo delete networkpolicy --all >/dev/null
sleep 5
[ "$(probe | grep -c REACHABLE)" = 4 ] || fail "probes should reach everything without policies"
pass "unobserved paths reachable without policies (control)"

log "B: generated policies applied"
$K apply -f "$WORK/policies.yaml" >/dev/null
sleep 8
[ "$(probe | grep -c blocked)" = 4 ] || fail "unobserved paths should be blocked with the policies"
pass "other namespace -> web/api/redis and client -> redis blocked"
sleep 20
if ! chain_healthy 20; then
  cat "$WORK/policies.yaml" >&2
  fail "observed traffic broke after applying the policies"
fi
pass "observed traffic still flows (client -> web -> api -> redis)"

log "diff against the cluster"
"$BIN" diff --kubeconfig "$AUDITOR" -f "$WORK/flows.json" --live -n demo --fail-on high \
  || fail "diff reports high findings on the generated policies"
pass "diff --live: no high findings"

log "C: a broken policy set is caught"
# Without redis' policy the namespace default-deny blocks api -> redis. The
# chain check must notice, and blame the api tier, or it proves nothing.
$K -n demo delete networkpolicy redis-npadvisor >/dev/null
sleep 8
chain_healthy 20 2>"$WORK/broken.txt" && fail "chain check passed with api -> redis blocked"
grep -q '^api: ' "$WORK/broken.txt" || { cat "$WORK/broken.txt"; fail "api -> redis breakage not attributed to api"; }
grep -q '^client: ' "$WORK/broken.txt" && { cat "$WORK/broken.txt"; fail "client -> web should still work"; }
pass "check fails when api -> redis is blocked, and blames api"

printf '\n\033[32mE2E PASSED\033[0m\n'

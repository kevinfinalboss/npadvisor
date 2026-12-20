# npadvisor

[![ci](https://github.com/kevinfinalboss/npadvisor/actions/workflows/ci.yml/badge.svg)](https://github.com/kevinfinalboss/npadvisor/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/kevinfinalboss/npadvisor)](https://github.com/kevinfinalboss/npadvisor/releases/latest)
[![license](https://img.shields.io/github/license/kevinfinalboss/npadvisor)](LICENSE)

**See who talks to whom in your Kubernetes cluster, generate least-privilege NetworkPolicies from real traffic, and find out what would break *before* you apply them.**

Most clusters run without NetworkPolicies. Usually that isn't because people don't care. It's because nobody knows the full communication map, and a wrong `default-deny` takes production down. npadvisor closes that gap:

| | |
|---|---|
| `record` | Records the traffic your workloads actually exchange, from Cilium's Hubble (nothing installed) or, on any other CNI, from short-lived conntrack agents it removes when done. |
| `generate` | Writes a default-deny plus one minimal policy per workload from what was observed. |
| `simulate` | Replays the recorded traffic against any set of policies (generated, handwritten, in Git or live in the cluster) and shows exactly what would be dropped, and by which policy. |
| `diff` | Audits existing policies against reality: blocked traffic, unprotected workloads, rules wider than the traffic they carry, rules nobody uses. It also writes verified fixes. |

npadvisor **never writes your policies to the cluster**. The only thing it ever creates is the temporary recording agent of `record --source conntrack`, in its own namespace, deleted at the end. It produces YAML for you to review and commit, so it fits GitOps (Argo CD, Flux) and code review.

It is **CNI-aware**: it knows that on Cilium an `ipBlock` never matches the ingress proxy, the nodes or the apiserver, and it reads and writes `CiliumNetworkPolicy` where a plain NetworkPolicy can't express the rule ([details](#cilium)).

## Install

**kubectl plugin** (via [krew](https://krew.sigs.k8s.io/)):

```bash
kubectl krew install npadvisor
kubectl npadvisor --help
```

**Binary:** download the archive for your OS and architecture (Linux, macOS, Windows; amd64 and arm64) from the [latest release](https://github.com/kevinfinalboss/npadvisor/releases/latest), check it against `checksums.txt` and put `npadvisor` on your `PATH`.

**From source:** `make build` (Go 1.27.5+) writes `bin/npadvisor`.

**Agent image.** `record --source conntrack` runs `ghcr.io/kevinfinalboss/npadvisor` on the nodes, at the same version as the CLI (`--agent-image` to use a mirror). Images are multi-arch and signed with keyless cosign:

```bash
cosign verify ghcr.io/kevinfinalboss/npadvisor:0.1.0 \
  --certificate-identity-regexp 'https://github.com/kevinfinalboss/npadvisor/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Quick start

```bash
# 1. record an hour of traffic (Hubble if Cilium has it, otherwise conntrack agents)
npadvisor record --duration 1h -o flows.json

# 2. what do the policies already in the cluster get wrong?
npadvisor diff -f flows.json --live

# 3. generate least-privilege policies and prove they don't break anything
npadvisor generate -f flows.json -o policies/
npadvisor simulate -f flows.json -p policies/
```

No cluster at hand? Every command except `record` works offline on the bundled examples:

```bash
make example
```

## `diff`: audit what you have

On the [Cilium example](examples/cilium), with three policies as people commonly write them:

```
$ npadvisor diff -f examples/cilium/flows.json -p examples/cilium/existing-policies.yaml
[HIGH] blocked-traffic  10.42.1.10 (ingress) -> dashboard/dashboard:3000/TCP
    observed traffic would be blocked at the ingress of dashboard/dashboard
    - by dashboard/dashboard
[HIGH] blocked-traffic  vault/vaultwarden -> kube-system/coredns:53/UDP
    observed traffic would be blocked at the egress of vault/vaultwarden
    - by vault/vaultwarden
[MEDIUM] broad-rule  monitoring/victoria-metrics (ingress rule 1)
    allows every pod in the cluster; observed traffic used it for 1 peer/port combination
    - rule: from all pods in all namespaces on 8428/TCP
    - observed: dashboard/dashboard 8428/TCP
[MEDIUM] empty-rule  vault/vaultwarden (egress rule 1)
    `egress: [{}]` allows nothing in Cilium: it only switches the endpoint to default deny for egress
    - in a Kubernetes NetworkPolicy `[{}]` means the opposite (allow everything); ...
...
7 flows vs 3 policies: 3 high, 2 medium, 3 low
2 fix policies would allow the blocked traffic (0 flows still blocked with them applied); write them with --fix-output
warning: policy dashboard/dashboard: ipBlock 10.42.0.0/16 covers 10.42.1.10 (ingress), but on Cilium ipBlock never matches that identity; ...
```

| Severity | Finding | Meaning |
|---|---|---|
| high | `blocked-traffic` | observed flows the policies would drop |
| medium | `unprotected-workload` | no policy isolates the workload's ingress |
| medium | `broad-rule` | the rule allows any peer, every pod, the internet or all ports, but far less was seen |
| medium | `empty-rule` | Cilium `[{}]` rule, which allows nothing |
| low | `unprotected-workload` | no policy isolates the workload's egress |
| low | `unused-rule` | no observed flow used the rule |

`--fix-output fixes.yaml` writes **additive** policies that allow the blocked traffic. Each one only declares the direction it repairs (`policyTypes: [Ingress]` or `[Egress]`), so applying it never isolates something that is open today. The fixes are re-simulated before they are offered. `--fail-on high` makes it a CI gate, and `-o json` gives machine-readable output.

## `simulate`: what would break?

```
$ npadvisor simulate -f examples/boutique/flows.json -p examples/boutique/existing-policy.yaml
VERDICT            SOURCE                 DESTINATION       PORT      POLICIES
BLOCKED (ingress)  shop/checkout          shop/cartservice  7070/TCP  shop/cartservice-allow-frontend
BLOCKED (ingress)  monitoring/prometheus  shop/cartservice  9090/TCP  shop/cartservice-allow-frontend

50 flows evaluated against 1 policies: 48 allowed, 2 blocked
```

It implements the NetworkPolicy semantics: isolation per direction, `policyTypes` defaulting, additive policies, `podSelector` / `namespaceSelector` (and both combined), `ipBlock` with `except`, protocols, `endPort` and named ports. When it can't evaluate something exactly, it warns instead of guessing. `--live` adds the policies currently in the cluster, and `--fail-on-block` exits with `2` for CI.

## `generate`: least privilege from real traffic

```bash
npadvisor generate -f flows.json -o policies/          # one <namespace>.yaml per namespace
npadvisor generate -f flows.json -n shop               # only the shop namespace, to stdout
npadvisor generate -f monday.json -f batch-night.json  # merge several recordings
```

- **Stable selectors.** It uses `app.kubernetes.io/name`(+`instance`), `app`, `k8s-app`… and never per-pod or per-rollout labels (`pod-template-hash`, `statefulset.kubernetes.io/pod-name`, …).
- **Cross-namespace peers** use the immutable `kubernetes.io/metadata.name` label.
- **Short policies.** Peers sharing the same ports are merged into one rule. A workload talking to many public addresses (P2P, crawlers) gets a single `0.0.0.0/0` block that excludes private ranges, with a warning (`--collapse-external`).
- **Safe defaults.** System namespaces (`kube-system`, `kube-public`, `kube-node-lease`) are left alone unless named with `-n`.
- **Deterministic output**, so re-running produces clean Git diffs.

## `record`: capture real traffic

```bash
npadvisor record -n shop -n payments --duration 30m -o flows.json
```

Two sources; `--source auto` (the default) uses Hubble when it finds Hubble Relay and conntrack otherwise.

- **`hubble`: Cilium.** npadvisor port-forwards to `hubble-relay` by itself (or takes `--hubble-addr`) and streams flows. Nothing is deployed. Only connection openings are kept (TCP SYN, non-reply UDP/SCTP).
- **`conntrack`: any CNI that sends pod traffic through the node's netfilter** (kube-proxy clusters: kindnet, Calico, Flannel, ...). npadvisor creates a fresh `npadvisor-xxxxxx` namespace with a DaemonSet of agents (`hostNetwork`, only `CAP_NET_ADMIN`, read-only root filesystem; the namespace is labeled for the `privileged` Pod Security level) that stream each node's connection tracking table, and deletes the namespace when recording ends, also on Ctrl-C (`--keep-agent` keeps it for debugging). Connections already open when the agents start are recorded too (`--no-existing` to skip them), Service traffic is resolved to the backend pod and target port, and a connection seen on both nodes is counted once. Not for Cilium with kube-proxy replacement, where traffic bypasses netfilter: use `hubble` there.
- **One entry per connection**, client → server.
- **Workload identities come from the API.** Pods are resolved through their owner references (Pod → ReplicaSet → Deployment, Job → CronJob), with full labels, namespace labels and named ports.
- **What is skipped, and why.** Node-to-pod traffic (kubelet probes) is ignored because CNIs always allow it, and so are Cilium's health traffic and node-to-node traffic. With Hubble, flows the current policies already drop are left out unless `--include-dropped`. A summary at the end says how much was skipped.
- **Stopping early.** Ctrl-C saves what was recorded so far.

**Permissions.** Both sources read pods, ReplicaSets, Jobs and namespaces to resolve workloads. `hubble` also needs `services` get and `pods/portforward` in the relay's namespace (unless `--hubble-addr`). `conntrack` additionally creates and deletes a namespace and a DaemonSet, follows the agents' logs (`pods/log`), and watches pods, services and nodes cluster-wide. Admission policies (Kyverno, Gatekeeper, PSA exemptions) must allow a `hostNetwork` pod with `NET_ADMIN` in `npadvisor-*` namespaces; with `--agent-image` you can point at a mirror if nodes can't pull from `ghcr.io`.

## Cilium

npadvisor switches to Cilium semantics automatically for Hubble recordings (`--cni auto`; force with `--cni cilium|generic`). The differences matter in practice:

- **On Cilium, `ipBlock` only matches addresses outside the cluster.** It never selects pods, nodes (`host`, `remote-node`), the apiserver (`kube-apiserver`) or the Gateway/Ingress proxy (`ingress`). A NetworkPolicy that "allows the gateway's IP" still blocks it. `generate` puts that traffic into a companion `CiliumNetworkPolicy` with `fromEntities` / `toEntities`, and `simulate` / `diff` flag the trap.
- **Cilium policies are evaluated:** `CiliumNetworkPolicy` and `CiliumClusterwideNetworkPolicy`, with endpoint selectors (including `k8s:`-prefixed and namespace labels), entities, `toCIDR` / `toCIDRSet` with `except`, ports with `ANY`, L4-only rules, `ingressDeny` / `egressDeny`, `enableDefaultDeny`, and the rule that a present section (even `[{}]`) turns default deny on. `toFQDNs`, `toServices`, L7 rules and host policies aren't evaluated; they are reported as warnings.

This was validated against a live k3s + Cilium 1.20 cluster: every flow Cilium forwarded is reported as allowed by the policies deployed there.

## Recording format

`flows.json` holds flows aggregated per workload (see [`examples/boutique/flows.json`](examples/boutique/flows.json)):

```json
{
  "version": "v1alpha1",
  "source": "hubble",
  "flows": [
    {
      "src": {"kind": "Pod", "namespace": "shop", "workload": "frontend", "labels": {"app.kubernetes.io/name": "frontend"}},
      "dst": {"kind": "Pod", "namespace": "shop", "workload": "checkout", "labels": {"app.kubernetes.io/name": "checkout"}, "namedPorts": {"grpc": 5050}},
      "port": 5050, "protocol": "TCP", "count": 12000
    },
    {
      "src": {"kind": "External", "ip": "10.42.1.10", "entities": ["ingress"]},
      "dst": {"kind": "Pod", "namespace": "shop", "workload": "frontend", "labels": {"app.kubernetes.io/name": "frontend"}},
      "port": 8080, "protocol": "TCP"
    }
  ]
}
```

## Roadmap

- [x] Policy generator, NetworkPolicy simulator, CLI
- [x] `record` from Hubble, with workload resolution and enrichment from the API
- [x] Cilium semantics and CiliumNetworkPolicy support
- [x] `diff`: blocked traffic, gaps, broad and unused rules, verified fixes
- [x] conntrack collector (ephemeral DaemonSet) for clusters without Hubble
- [x] kubectl plugin via krew, release binaries and signed images
- [x] end-to-end test on kind: record, generate, apply, verify enforcement
- [ ] Helm chart for continuous mode (agent + server)
- [ ] Web UI: communication graph and interactive simulation

## Caveats

- Generated policies and `unused-rule` findings only know about traffic that was observed. **Record long enough** to see cron jobs, batch work and failover paths before enforcing them.
- A namespace-wide `default-deny` also affects pods that produced no traffic during the recording.
- How pod IPs inside `ipBlock` are handled depends on the CNI. The simulator flags this case.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the commit convention and the checks to run (`make lint vuln test example e2e`).

## License

[Apache License 2.0](LICENSE)

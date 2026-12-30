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
| `diff` | Audits existing policies against reality: blocked traffic, unprotected workloads, rules wider than the traffic they carry, rules nobody uses, and what the recording can't vouch for. It also writes verified fixes. |

`ui` puts all of it on a map in your browser, where you can edit policies and watch what breaks.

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
7 flows vs 3 policies: 3 high, 2 medium, 4 low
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
| low | `missed-cronjob` | the CronJob didn't run during the recording, so nothing is known about its traffic |
| info | `silent-workload` | the workload had no traffic during the recording |
| info | `rare-traffic` | the flow was seen only once or twice |

`--fix-output fixes.yaml` writes **additive** policies that allow the blocked traffic. Each one only declares the direction it repairs (`policyTypes: [Ingress]` or `[Egress]`), so applying it never isolates something that is open today. The fixes are re-simulated before they are offered. `--fail-on high` makes it a CI gate, `-o markdown` writes a report for a pull request, and `-o json` gives machine-readable output. `info` findings are hidden unless you pass `--min-severity info`.

### In pull requests: the GitHub Action

The action runs `diff` on the policies in the pull request and comments with the observed traffic they would block. The comment is updated on every push.

```yaml
on:
  pull_request:
    paths: [k8s/netpol/**]

permissions:
  contents: read
  pull-requests: write # for the comment

jobs:
  npadvisor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: kevinfinalboss/npadvisor@v0.2.0
        with:
          flows: flows.json
          policies: k8s/netpol/
          fail-on: high # or medium, low, none
```

**The recording is sensitive**: it maps your workloads, with their labels and addresses, and the comment names the ones in the findings. Don't use this in a public repository. If too many people can read the repository with the policies, keep the recording in another one and fetch it with a read-only deploy key:

```yaml
      - uses: actions/checkout@v7
        with:
          repository: your-org/network-recordings
          ssh-key: ${{ secrets.RECORDINGS_DEPLOY_KEY }}
          path: recordings
      - uses: kevinfinalboss/npadvisor@v0.2.0
        with:
          flows: recordings/production.json
          policies: k8s/netpol/
```

Pull requests from forks get a read-only token, so there the report only goes to the job summary. See [`action.yml`](action.yml) for every input.

## `simulate`: what would break?

```
$ npadvisor simulate -f examples/boutique/flows.json -p examples/boutique/existing-policy.yaml
VERDICT            SOURCE                 DESTINATION       PORT      POLICIES
BLOCKED (ingress)  shop/checkout          shop/cartservice  7070/TCP  shop/cartservice-allow-frontend
BLOCKED (ingress)  monitoring/prometheus  shop/cartservice  9090/TCP  shop/cartservice-allow-frontend

50 flows evaluated against 1 policies: 48 allowed, 2 blocked
```

It implements the NetworkPolicy semantics: isolation per direction, `policyTypes` defaulting, additive policies, `podSelector` / `namespaceSelector` (and both combined), `ipBlock` with `except`, protocols, `endPort` and named ports. Cluster admin policies are evaluated too, in their tiers: `ClusterNetworkPolicy`, and the older `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy`. When it can't evaluate something exactly, it warns instead of guessing. `--live` adds the policies currently in the cluster, and `--fail-on-block` exits with `2` for CI.

## `generate`: least privilege from real traffic

```bash
npadvisor generate -f flows.json -o policies/          # one <namespace>.yaml per namespace
npadvisor generate -f flows.json -n shop               # only the shop namespace, to stdout
npadvisor generate -f monday.json -f batch-night.json  # merge several recordings
```

- **Stable selectors.** It uses `app.kubernetes.io/name`(+`instance`), `app`, `k8s-app`… and never per-pod or per-rollout labels (`pod-template-hash`, `statefulset.kubernetes.io/pod-name`, …).
- **Cross-namespace peers** use the immutable `kubernetes.io/metadata.name` label.
- **Short policies.** Peers sharing the same ports are merged into one rule. A workload talking to many public addresses (P2P, crawlers) gets a single `0.0.0.0/0` block that excludes private ranges, with a warning (`--collapse-external`).
- **Names instead of addresses.** On Cilium, egress to a host whose DNS name was recorded is allowed by name ([details](#cilium)).
- **Blind spots.** It warns about CronJobs that didn't run during the recording, workloads that had no traffic, and flows seen only once or twice.
- **Safe defaults.** System namespaces (`kube-system`, `kube-public`, `kube-node-lease`) are left alone unless named with `-n`.
- **Deterministic output**, so re-running produces clean Git diffs.

## `ui`: see it, and try changes

```bash
npadvisor ui -f flows.json                 # generate a starting point on the page
npadvisor ui -f flows.json -p k8s/netpol/  # or start from the policies in Git
npadvisor ui -f flows.json --live          # or from the ones in the cluster
```

Opens a map with a lane per namespace, callers on the left. Edit the policies next to it and the map follows: a blocked connection is cut at the side that blocks it, and the list names the policy responsible. When you like the result, download the YAML.

It runs on your machine, from the same binary, and needs no internet access. Nothing is written to the cluster or to your files. The page only answers at the address the command prints, which holds a random token.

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

**Permissions.** Both sources read pods, ReplicaSets, Jobs and namespaces to resolve workloads, and list Deployments, StatefulSets, DaemonSets and CronJobs to know which ones had no traffic (without that permission, `record` warns and goes on). `hubble` also needs `services` get and `pods/portforward` in the relay's namespace (unless `--hubble-addr`). `conntrack` additionally creates and deletes a namespace and a DaemonSet, follows the agents' logs (`pods/log`), and watches pods, services and nodes cluster-wide. Admission policies (Kyverno, Gatekeeper, PSA exemptions) must allow a `hostNetwork` pod with `NET_ADMIN` in `npadvisor-*` namespaces; with `--agent-image` you can point at a mirror if nodes can't pull from `ghcr.io`. [`examples/rbac/npadvisor.yaml`](examples/rbac/npadvisor.yaml) has these permissions, and the ones for `--live`, as roles ready to bind.

## Cilium

npadvisor switches to Cilium semantics automatically for Hubble recordings (`--cni auto`; force with `--cni cilium|generic`). The differences matter in practice:

- **On Cilium, `ipBlock` only matches addresses outside the cluster.** It never selects pods, nodes (`host`, `remote-node`), the apiserver (`kube-apiserver`) or the Gateway/Ingress proxy (`ingress`). A NetworkPolicy that "allows the gateway's IP" still blocks it. `generate` puts that traffic into a companion `CiliumNetworkPolicy` with `fromEntities` / `toEntities`, and `simulate` / `diff` flag the trap.
- **Cilium policies are evaluated:** `CiliumNetworkPolicy` and `CiliumClusterwideNetworkPolicy`, with endpoint selectors (including `k8s:`-prefixed and namespace labels), entities, `toCIDR` / `toCIDRSet` with `except`, ports with `ANY`, L4-only rules, `ingressDeny` / `egressDeny`, `enableDefaultDeny`, and the rule that a present section (even `[{}]`) turns default deny on. `toFQDNs` is matched against the DNS names in the recording. `toServices`, L7 rules and host policies aren't evaluated; they are reported as warnings.

- **Egress by DNS name.** An external service's address changes, so an `ipBlock` for it breaks sooner or later. When Hubble knows the name behind an address, `generate` writes a `CiliumNetworkPolicy` with `toFQDNs`, plus the DNS rule Cilium needs to learn the names. Hubble only knows names for pods whose lookups already go through [Cilium's DNS proxy](https://docs.cilium.io/en/stable/security/policy/language/#dns-based); traffic without a name stays an `ipBlock`. Turn it off with `--fqdn=false`.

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
- [x] GitHub Action that reviews policy changes in pull requests
- [x] Egress by DNS name (`toFQDNs`) on Cilium
- [x] Cluster admin policies (`ClusterNetworkPolicy`) in the simulator
- [ ] Helm chart for continuous mode (agent + server, with the UI on live data)
- [x] Local web UI: communication map and interactive simulation

## Caveats

- Generated policies and `unused-rule` findings only know about traffic that was observed. **Record long enough** to see cron jobs, batch work and failover paths before enforcing them.
- A namespace-wide `default-deny` also affects pods that produced no traffic during the recording.
- How pod IPs inside `ipBlock` are handled depends on the CNI. The simulator flags this case.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the commit convention and the checks to run (`make lint vuln test example e2e`).

## License

[Apache License 2.0](LICENSE)

# npadvisor

**See who talks to whom in your Kubernetes cluster, generate least-privilege NetworkPolicies from real traffic, and find out what would break *before* you apply them.**

Most clusters run without NetworkPolicies. Usually that isn't because people don't care. It's because nobody knows the full communication map, and a wrong `default-deny` takes production down. npadvisor closes that gap:

| | |
|---|---|
| `record` | Records the traffic your workloads actually exchange (today from Cilium's Hubble; nothing is installed in the cluster). |
| `generate` | Writes a default-deny plus one minimal policy per workload from what was observed. |
| `simulate` | Replays the recorded traffic against any set of policies (generated, handwritten, in Git or live in the cluster) and shows exactly what would be dropped, and by which policy. |
| `diff` | Audits existing policies against reality: blocked traffic, unprotected workloads, rules wider than the traffic they carry, rules nobody uses. It also writes verified fixes. |

npadvisor **never writes to your cluster**. It produces YAML for you to review and commit, so it fits GitOps (Argo CD, Flux) and code review.

It is **CNI-aware**: it knows that on Cilium an `ipBlock` never matches the ingress proxy, the nodes or the apiserver, and it reads and writes `CiliumNetworkPolicy` where a plain NetworkPolicy can't express the rule ([details](#cilium)).

## Quick start

```bash
make build

# 1. record an hour of traffic (needs Cilium with Hubble Relay)
./bin/npadvisor record --duration 1h -o flows.json

# 2. what do the policies already in the cluster get wrong?
./bin/npadvisor diff -f flows.json --live

# 3. generate least-privilege policies and prove they don't break anything
./bin/npadvisor generate -f flows.json -o policies/
./bin/npadvisor simulate -f flows.json -p policies/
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

- **Source: Hubble.** npadvisor port-forwards to `hubble-relay` by itself (or takes `--hubble-addr`) and streams flows. Nothing is deployed.
- **One entry per connection.** Only connection openings are kept (TCP SYN, non-reply UDP/SCTP), so each connection counts once, client → server.
- **Workload identities come from the API.** Pods are resolved through their owner references (Pod → ReplicaSet → Deployment, Job → CronJob), with full labels, namespace labels and named ports.
- **What is skipped, and why.** Node-to-pod traffic (kubelet probes) is ignored because CNIs always allow it, and so is Cilium's health traffic. Flows the current policies already drop are left out unless `--include-dropped`. A summary at the end says how much was skipped.
- **Stopping early.** Ctrl-C saves what was recorded so far.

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
- [ ] conntrack collector (ephemeral DaemonSet) for clusters without Hubble
- [ ] kubectl plugin via krew, release binaries and signed images
- [ ] Helm chart for continuous mode (agent + server)
- [ ] Web UI: communication graph and interactive simulation

## Caveats

- Generated policies and `unused-rule` findings only know about traffic that was observed. **Record long enough** to see cron jobs, batch work and failover paths before enforcing them.
- A namespace-wide `default-deny` also affects pods that produced no traffic during the recording.
- How pod IPs inside `ipBlock` are handled depends on the CNI. The simulator flags this case.

## License

[Apache License 2.0](LICENSE)

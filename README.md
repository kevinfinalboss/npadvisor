# npadvisor

**See who talks to whom in your Kubernetes cluster, generate least-privilege NetworkPolicies from real traffic, and find out what would break *before* you apply them.**

Most clusters run without NetworkPolicies. Usually that isn't because people don't care. It's because nobody knows the full communication map, and a wrong `default-deny` takes production down. npadvisor closes that gap:

1. **Record** the traffic your workloads actually exchange *(coming next, see the roadmap)*.
2. **Generate** a default-deny plus one minimal policy per workload from what was observed.
3. **Simulate** any set of policies (generated, handwritten or already in Git) against the recorded traffic, and see exactly which flows would be dropped and by which policy.

npadvisor **never writes to your cluster**. It produces YAML for you to review and commit, so it fits GitOps (Argo CD, Flux) and code review.

## Quick start (offline, no cluster needed)

```bash
make build

# A handwritten policy someone was about to apply. What breaks?
./bin/npadvisor simulate -f examples/boutique/flows.json -p examples/boutique/existing-policy.yaml
```

```
VERDICT            SOURCE                 DESTINATION       PORT      POLICIES
BLOCKED (ingress)  shop/checkout          shop/cartservice  7070/TCP  shop/cartservice-allow-frontend
BLOCKED (ingress)  monitoring/prometheus  shop/cartservice  9090/TCP  shop/cartservice-allow-frontend

50 flows evaluated against 1 policies: 48 allowed, 2 blocked
```

The policy forgot that `checkout` also calls the cart and that Prometheus scrapes it. Now let npadvisor write them instead:

```bash
./bin/npadvisor generate -f examples/boutique/flows.json -o policies/
./bin/npadvisor simulate -f examples/boutique/flows.json -p policies/
# 50 flows evaluated against 15 policies: 50 allowed, 0 blocked
```

A generated policy looks like this (trimmed):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: checkout-npadvisor
  namespace: shop
  labels:
    app.kubernetes.io/managed-by: npadvisor
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: checkout
  policyTypes: [Ingress, Egress]
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app.kubernetes.io/name: frontend
    ports:
    - {port: 5050, protocol: TCP}
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - {port: 53, protocol: TCP}
    - {port: 53, protocol: UDP}
  # ...
```

## Commands

### `generate`

```
npadvisor generate -f flows.json [-o dir/] [-n namespace ...] [flags]
```

| Flag | Default | |
|---|---|---|
| `-o, --output-dir` | stdout | write one `<namespace>.yaml` per namespace |
| `-n, --namespace` | all | only these namespaces |
| `--exclude-namespace` | `kube-system,kube-public,kube-node-lease` | skipped unless named with `-n` |
| `--default-deny` | `true` | add a `default-deny-all` policy per namespace |
| `--external-prefix` | `32` | group external IPv4 destinations into `/N` ipBlocks |

How it builds policies:
- **Selectors are stable.** It picks `app.kubernetes.io/name`(+`instance`), `app`, `k8s-app`… and never uses per-pod or per-rollout labels such as `pod-template-hash` or `statefulset.kubernetes.io/pod-name`.
- **Cross-namespace peers** use the immutable `kubernetes.io/metadata.name` label.
- **Peers that share the same ports are merged** into one rule, so policies stay short.
- **Output is deterministic**, so re-running produces clean Git diffs.

### `simulate`

```
npadvisor simulate -f flows.json -p policies/ [-p more.yaml] [--all] [-o json] [--fail-on-block]
```

The simulator implements the NetworkPolicy semantics: pod isolation per direction, `policyTypes` defaulting, additive policies, `podSelector` / `namespaceSelector` (and both combined), `ipBlock` with `except`, protocols, `endPort` and named ports. When it can't evaluate something exactly, it warns instead of guessing.

**In CI**, `--fail-on-block` exits with code `2` when a change would block observed traffic, so a PR that edits your policies can be checked against reality.

## Recording format

`flows.json` is a list of flows aggregated per workload (see [`examples/boutique/flows.json`](examples/boutique/flows.json)):

```json
{
  "version": "v1alpha1",
  "flows": [
    {
      "src": {"kind": "Pod", "namespace": "shop", "workload": "frontend", "labels": {"app.kubernetes.io/name": "frontend"}},
      "dst": {"kind": "Pod", "namespace": "shop", "workload": "checkout", "labels": {"app.kubernetes.io/name": "checkout"}, "namedPorts": {"grpc": 5050}},
      "port": 5050, "protocol": "TCP", "count": 12000
    },
    {
      "src": {"kind": "Pod", "namespace": "shop", "workload": "payment", "labels": {"app.kubernetes.io/name": "payment"}},
      "dst": {"kind": "External", "ip": "203.0.113.10"},
      "port": 443, "protocol": "TCP"
    }
  ]
}
```

## Roadmap

- [x] Flow model, policy generator, NetworkPolicy simulator, CLI
- [ ] `record`: ephemeral conntrack-based collector (DaemonSet) with IP → workload resolution via informers
- [ ] `diff`: existing policies vs. real traffic (unused rules, uncovered flows)
- [ ] kubectl plugin via krew, release binaries and signed images
- [ ] Helm chart for continuous mode (agent + server)
- [ ] Web UI: communication graph and interactive simulation
- [ ] eBPF collector (`cilium/ebpf`, CO-RE) and Hubble as an alternative flow source

## Caveats

- Generated policies only know about traffic that was observed. **Record long enough** to see cron jobs, batch work and failover paths before enforcing them.
- A namespace-wide `default-deny` also affects pods that produced no traffic during the recording.
- How pod IPs inside `ipBlock` are handled depends on the CNI. The simulator flags this case.

## License

[Apache License 2.0](LICENSE)

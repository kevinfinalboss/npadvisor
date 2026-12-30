// Package flow defines the observed-traffic model shared by the collector,
// the policy generator and the simulator.
package flow

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// SchemaVersion is bumped whenever the recording format changes incompatibly.
const SchemaVersion = "v1alpha1"

// EndpointKind tells whether an endpoint is a pod inside the cluster or
// something outside it (another network, the internet, a node).
type EndpointKind string

const (
	KindPod      EndpointKind = "Pod"
	KindExternal EndpointKind = "External"
)

// Endpoint is one side of a flow, already resolved to its workload.
type Endpoint struct {
	Kind EndpointKind `json:"kind"`
	IP   string       `json:"ip,omitempty"`
	// Entities are the special identities the CNI gave a non-pod endpoint,
	// using Cilium's names: world, host, remote-node, kube-apiserver,
	// ingress. Empty means an ordinary external address (world).
	Entities []string `json:"entities,omitempty"`
	// Names are the DNS names the address was resolved from, when the source
	// knows them (Hubble does if Cilium's DNS proxy is in use). Lower case,
	// without the trailing dot. Only set for addresses outside the cluster.
	Names []string `json:"names,omitempty"`

	// The fields below are only set for KindPod.
	Namespace       string            `json:"namespace,omitempty"`
	Workload        string            `json:"workload,omitempty"`     // e.g. "checkout"
	WorkloadKind    string            `json:"workloadKind,omitempty"` // e.g. "Deployment"
	Labels          map[string]string `json:"labels,omitempty"`
	NamespaceLabels map[string]string `json:"namespaceLabels,omitempty"`
	// NamedPorts maps container port names to numbers, so policies that
	// reference ports by name can be evaluated.
	NamedPorts map[string]int32 `json:"namedPorts,omitempty"`

	// PodName is one pod seen for the workload. Only used while recording,
	// to look the pod up in the API; not persisted.
	PodName string `json:"-"`
}

// IsPod reports whether the endpoint is a pod in the cluster.
func (e Endpoint) IsPod() bool { return e.Kind == KindPod }

// IsWorld reports whether the endpoint is an ordinary address outside the
// cluster, as opposed to a pod or a node/apiserver/ingress identity.
func (e Endpoint) IsWorld() bool {
	if e.IsPod() {
		return false
	}
	for _, en := range e.Entities {
		if en != "world" && en != "world-ipv4" && en != "world-ipv6" {
			return false
		}
	}
	return true
}

// HasEntity reports whether the endpoint carries the given entity.
func (e Endpoint) HasEntity(name string) bool {
	for _, en := range e.Entities {
		if en == name {
			return true
		}
	}
	return false
}

// Key identifies the workload (or external IP) behind an endpoint.
func (e Endpoint) Key() string {
	if e.IsPod() {
		return e.Namespace + "/" + e.Workload
	}
	return "external/" + e.IP
}

// String is a human-friendly representation used in reports.
func (e Endpoint) String() string {
	if e.IsPod() {
		return e.Namespace + "/" + e.Workload
	}
	if !e.IsWorld() {
		return e.IP + " (" + strings.Join(e.Entities, ",") + ")"
	}
	return e.IP
}

// NamespaceLabelsWithName returns the namespace labels including the
// immutable kubernetes.io/metadata.name label that the API server sets.
func (e Endpoint) NamespaceLabelsWithName() map[string]string {
	out := make(map[string]string, len(e.NamespaceLabels)+1)
	for k, v := range e.NamespaceLabels {
		out[k] = v
	}
	if e.Namespace != "" {
		out["kubernetes.io/metadata.name"] = e.Namespace
	}
	return out
}

// Flow is an aggregated connection seen between two endpoints. Port and
// Protocol always refer to the destination side.
type Flow struct {
	Src       Endpoint  `json:"src"`
	Dst       Endpoint  `json:"dst"`
	Port      int32     `json:"port"`
	Protocol  string    `json:"protocol"` // TCP, UDP or SCTP
	Count     int64     `json:"count,omitempty"`
	FirstSeen time.Time `json:"firstSeen,omitempty"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
}

// String renders the flow as "src -> dst:port/proto".
func (f Flow) String() string {
	return fmt.Sprintf("%s -> %s:%d/%s", f.Src, f.Dst, f.Port, f.Protocol)
}

// Recording is the file format produced by `npadvisor record`.
type Recording struct {
	Version string `json:"version"`
	Cluster string `json:"cluster,omitempty"`
	// Source is the collector that produced the recording, e.g. "hubble".
	// Tools use it to pick CNI-specific semantics.
	Source string    `json:"source,omitempty"`
	Start  time.Time `json:"start,omitempty"`
	End    time.Time `json:"end,omitempty"`
	Flows  []Flow    `json:"flows"`
	// Workloads lists what was deployed in the recorded namespaces, so tools
	// can tell "has no traffic" from "was never seen". Empty when the
	// recorder couldn't read it.
	Workloads []Workload `json:"workloads,omitempty"`
}

// Workload is a deployed workload, whether or not it had traffic.
type Workload struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	// Schedule is set for CronJobs.
	Schedule string `json:"schedule,omitempty"`
	// Ran tells whether a CronJob had a job running during the recording.
	Ran bool `json:"ran,omitempty"`
}

// Key matches Endpoint.Key for the workload's pods.
func (w Workload) Key() string { return w.Namespace + "/" + w.Name }

// Load reads a recording from a JSON file.
func Load(path string) (*Recording, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Recording
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if r.Version != "" && r.Version != SchemaVersion {
		return nil, fmt.Errorf("%s: unsupported recording version %q (want %q)", path, r.Version, SchemaVersion)
	}
	for i := range r.Flows {
		if r.Flows[i].Protocol == "" {
			r.Flows[i].Protocol = "TCP"
		}
	}
	return &r, nil
}

// Save writes a recording as indented JSON.
func Save(path string, r *Recording) error {
	if r.Version == "" {
		r.Version = SchemaVersion
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

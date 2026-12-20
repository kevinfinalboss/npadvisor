// Package agent is the node-side half of `record --source conntrack`: it runs
// in an ephemeral DaemonSet and prints connection events as JSON lines on
// stdout, which the CLI reads through the pod logs.
package agent

import "time"

// Event is one connection seen by the node's connection tracker. Src/Dst are
// the original direction (initiator -> target as addressed); ReplySrc is
// where the reply comes from, which is the real backend when the target was
// a Service (DNAT).
type Event struct {
	Time     time.Time `json:"t"`
	Existing bool      `json:"existing,omitempty"` // already open when the agent started
	Proto    string    `json:"proto"`
	Src      string    `json:"src"`
	SrcPort  uint16    `json:"sport"`
	Dst      string    `json:"dst"`
	DstPort  uint16    `json:"dport"`
	ReplySrc string    `json:"rsrc"`
	// ReplySrcPort is the backend port after DNAT.
	ReplySrcPort uint16 `json:"rsport"`
}

// Hello is printed once at startup so the CLI knows the agent is listening.
type Hello struct {
	Agent string `json:"agent"` // "conntrack"
	Node  string `json:"node"`
	Error string `json:"error,omitempty"`
}

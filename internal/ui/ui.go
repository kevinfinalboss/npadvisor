// Package ui serves a local web page with the map of recorded traffic and an
// editor that simulates policy changes against it.
package ui

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/kevinfinalboss/npadvisor/pkg/coverage"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/generate"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
)

//go:embed static
var static embed.FS

const maxBody = 16 << 20

// Config is what the page works on.
type Config struct {
	Recording *flow.Recording
	// Policies is the YAML the editor starts with.
	Policies string
	// Fixed are policies that always apply and can't be edited: the
	// cluster's admin policies.
	Fixed  []policy.AdminPolicy
	Cilium bool
}

// Server is an http.Handler for one session.
type Server struct {
	cfg   Config
	token string
	mux   *http.ServeMux
}

// New returns a server. It only answers below Path, which has a random
// token: other users of the machine and other sites open in the browser can
// reach the port, but can't guess the address.
func New(cfg Config) (*Server, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, token: hex.EncodeToString(b), mux: http.NewServeMux()}
	files, err := fs.Sub(static, "static")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET "+s.Path(), http.StripPrefix(s.Path(), http.FileServerFS(files)))
	s.mux.HandleFunc("GET "+s.Path()+"api/state", s.state)
	s.mux.HandleFunc("POST "+s.Path()+"api/simulate", s.simulate)
	s.mux.HandleFunc("POST "+s.Path()+"api/generate", s.generate)
	return s, nil
}

// Path is where the page is, such as "/3f…/".
func (s *Server) Path() string { return "/" + s.token + "/" }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer") // the address holds the token
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

type node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"` // empty: outside the cluster
	Kind      string `json:"kind,omitempty"`
	// Plain marks an address nothing else is known about.
	Plain bool `json:"plain,omitempty"`
}

type connection struct {
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
	Count    int64  `json:"count"`
}

type stateResponse struct {
	Cluster     string       `json:"cluster,omitempty"`
	Start       *time.Time   `json:"start,omitempty"`
	End         *time.Time   `json:"end,omitempty"`
	Nodes       []node       `json:"nodes"`
	Connections []connection `json:"connections"`
	Policies    string       `json:"policies"`
	Fixed       []string     `json:"fixed"`
	// Notes are the blind spots of the recording.
	Notes []string `json:"notes"`
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	rec := s.cfg.Recording
	res := stateResponse{Cluster: rec.Cluster, Policies: s.cfg.Policies, Nodes: []node{}, Connections: []connection{}, Fixed: []string{}}
	if !rec.Start.IsZero() && !rec.End.IsZero() {
		res.Start, res.End = &rec.Start, &rec.End
	}
	seen := map[string]bool{}
	add := func(ep flow.Endpoint) string {
		id := ep.Key()
		if seen[id] {
			return id
		}
		seen[id] = true
		n := node{ID: id, Name: ep.Workload, Namespace: ep.Namespace, Kind: ep.WorkloadKind}
		if !ep.IsPod() {
			n = node{ID: id, Name: ep.String(), Plain: ep.IsWorld()}
			if len(ep.Names) > 0 {
				n.Name, n.Kind, n.Plain = ep.Names[0], ep.IP, false
			}
		}
		res.Nodes = append(res.Nodes, n)
		return id
	}
	for _, f := range rec.Flows {
		res.Connections = append(res.Connections, connection{
			Src: add(f.Src), Dst: add(f.Dst), Port: f.Port, Protocol: f.Protocol, Count: f.Count,
		})
	}
	for i := range s.cfg.Fixed {
		res.Fixed = append(res.Fixed, s.cfg.Fixed[i].Name())
	}
	system := map[string]bool{}
	for _, ns := range generate.DefaultOptions().ExcludeNamespaces {
		system[ns] = true
	}
	res.Notes = coverage.Analyze(rec.Flows, rec.Workloads, func(ns string) bool { return !system[ns] }).Warnings()
	writeJSON(w, http.StatusOK, res)
}

type verdict struct {
	// Blocked is "", "egress" (at the source) or "ingress" (at the
	// destination).
	Blocked string `json:"blocked,omitempty"`
	// By lists the policies that block the connection, or that allow it.
	By []string `json:"by,omitempty"`
}

type simulateResponse struct {
	// Verdicts has one entry per connection of the state, in its order.
	Verdicts []verdict `json:"verdicts"`
	Blocked  int       `json:"blocked"`
	Policies int       `json:"policies"`
	// Open lists the workloads any pod can reach: nothing isolates their
	// ingress.
	Open     []string `json:"open"`
	Warnings []string `json:"warnings"`
}

func (s *Server) simulate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Policies string `json:"policies"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		status := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			status = http.StatusRequestEntityTooLarge
		}
		writeError(w, status, err)
		return
	}
	set, err := policy.Parse([]byte(req.Policies))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	set.Admin = append(set.Admin, s.cfg.Fixed...)
	rep, err := simulate.Run(s.cfg.Recording.Flows, set, simulate.Options{Cilium: s.cfg.Cilium})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	res := simulateResponse{Verdicts: make([]verdict, len(rep.Results)), Blocked: rep.Blocked, Policies: set.Len(), Open: []string{}, Warnings: rep.Warnings}
	for i, x := range rep.Results {
		switch x.Verdict {
		case simulate.BlockedByEgress:
			res.Verdicts[i] = verdict{Blocked: "egress", By: x.Isolating}
		case simulate.BlockedByIngress:
			res.Verdicts[i] = verdict{Blocked: "ingress", By: x.Isolating}
		default:
			res.Verdicts[i] = verdict{By: x.AllowedBy}
		}
	}
	for _, wl := range rep.Workloads {
		if !wl.Ingress {
			res.Open = append(res.Open, wl.Workload)
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) generate(w http.ResponseWriter, _ *http.Request) {
	opts := generate.DefaultOptions()
	opts.Cilium = s.cfg.Cilium
	gen, err := generate.Generate(s.cfg.Recording.Flows, opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	b, err := policy.Marshal(gen.Policies)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": string(b), "warnings": gen.Warnings})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away: nothing to do
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

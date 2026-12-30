// Package policy loads and writes network policy manifests: Kubernetes
// NetworkPolicies, the supported subset of Cilium policies, and (read only)
// the cluster-scoped admin policies.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

// Set is a collection of policies of every supported kind.
type Set struct {
	Kubernetes []networkingv1.NetworkPolicy
	Cilium     []CiliumPolicy
	// Admin holds the cluster-scoped policies of policy.networking.k8s.io.
	// They are only read, never generated.
	Admin []AdminPolicy
}

// Len is the total number of policies.
func (s *Set) Len() int { return len(s.Kubernetes) + len(s.Cilium) + len(s.Admin) }

// Add appends another set.
func (s *Set) Add(o *Set) {
	s.Kubernetes = append(s.Kubernetes, o.Kubernetes...)
	s.Cilium = append(s.Cilium, o.Cilium...)
	s.Admin = append(s.Admin, o.Admin...)
}

var docSeparator = regexp.MustCompile(`(?m)^---\s*$`)

// File is a file that may hold policies.
type File struct {
	Path string
	Data []byte
}

// LoadPaths reads policies from files or directories (recursively,
// *.yaml/*.yml/*.json). Documents of other kinds are skipped.
func LoadPaths(paths ...string) (*Set, error) {
	files, err := ReadFiles(paths...)
	if err != nil {
		return nil, err
	}
	out := &Set{}
	for _, f := range files {
		set, err := Parse(f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		out.Add(set)
	}
	return out, nil
}

// ReadFiles returns the files LoadPaths would parse.
func ReadFiles(paths ...string) ([]File, error) {
	var out []File
	for _, p := range paths {
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml", ".json":
			default:
				if path != p { // only filter by extension inside directories
					return nil
				}
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			out = append(out, File{Path: path, Data: b})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

type typeMeta struct {
	Kind  string            `json:"kind"`
	Items []json.RawMessage `json:"items"`
}

// Parse decodes every supported policy found in a (multi-document) YAML or
// JSON blob, including the items of a List (as `kubectl get -o yaml` gives).
func Parse(b []byte) (*Set, error) {
	out := &Set{}
	docs := docSeparator.Split(string(b), -1)
	line := 1
	for _, doc := range docs {
		start := line
		line += strings.Count(doc, "\n")
		// Line numbers in YAML errors count from the start of the document.
		where := func(err error) error {
			if start == 1 {
				return err
			}
			return fmt.Errorf("in the document that starts at line %d: %w", start, err)
		}
		if strings.TrimSpace(doc) == "" {
			continue
		}
		js, err := yaml.YAMLToJSON([]byte(doc))
		if err != nil {
			return nil, where(err)
		}
		if bytes.Equal(bytes.TrimSpace(js), []byte("null")) {
			continue
		}
		if err := decode(js, out); err != nil {
			return nil, where(err)
		}
	}
	return out, nil
}

func decode(js []byte, out *Set) error {
	var tm typeMeta
	if err := json.Unmarshal(js, &tm); err != nil {
		return err
	}
	switch tm.Kind {
	case "NetworkPolicy":
		var np networkingv1.NetworkPolicy
		// Strict: a typo like "podSelctor" would otherwise select every pod.
		if err := yaml.UnmarshalStrict(js, &np); err != nil {
			return err
		}
		if np.Namespace == "" {
			np.Namespace = "default"
		}
		out.Kubernetes = append(out.Kubernetes, np)
	case "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy":
		cp, err := decodeCilium(js)
		if err != nil {
			return err
		}
		if err := cp.Validate(); err != nil {
			return err
		}
		out.Cilium = append(out.Cilium, *cp)
	case "AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy":
		ap, err := decodeAdmin(js)
		if err != nil {
			return err
		}
		if ap != nil {
			out.Admin = append(out.Admin, *ap)
		}
	case "List", "NetworkPolicyList", "CiliumNetworkPolicyList", "CiliumClusterwideNetworkPolicyList",
		"AdminNetworkPolicyList", "BaselineAdminNetworkPolicyList", "ClusterNetworkPolicyList":
		for _, item := range tm.Items {
			if err := decode(item, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// Marshal renders the set as a multi-document YAML stream: Kubernetes
// policies first, then Cilium ones. Admin policies are left out.
func Marshal(s *Set) ([]byte, error) {
	var docs [][]byte
	for i := range s.Kubernetes {
		p := s.Kubernetes[i]
		p.APIVersion = "networking.k8s.io/v1"
		p.Kind = "NetworkPolicy"
		b, err := yaml.Marshal(p)
		if err != nil {
			return nil, err
		}
		docs = append(docs, b)
	}
	for i := range s.Cilium {
		p := s.Cilium[i]
		if p.APIVersion == "" {
			p.APIVersion = "cilium.io/v2"
		}
		if p.Kind == "" {
			p.Kind = "CiliumNetworkPolicy"
		}
		b, err := yaml.Marshal(p)
		if err != nil {
			return nil, err
		}
		docs = append(docs, b)
	}
	var buf bytes.Buffer
	for i, d := range docs {
		if i > 0 {
			buf.WriteString("---\n")
		}
		buf.Write(cleanup(d))
	}
	return buf.Bytes(), nil
}

// MarshalKubernetes is Marshal for plain NetworkPolicies.
func MarshalKubernetes(pols []networkingv1.NetworkPolicy) ([]byte, error) {
	return Marshal(&Set{Kubernetes: pols})
}

// cleanup drops the noise yaml.Marshal leaves from zero-valued metadata.
func cleanup(b []byte) []byte {
	lines := strings.Split(string(b), "\n")
	out := lines[:0]
	for _, l := range lines {
		if strings.TrimSpace(l) == "creationTimestamp: null" {
			continue
		}
		out = append(out, l)
	}
	return []byte(strings.Join(out, "\n"))
}

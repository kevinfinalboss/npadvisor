// Package policy loads and writes Kubernetes NetworkPolicy manifests.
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

var docSeparator = regexp.MustCompile(`(?m)^---\s*$`)

// LoadPaths reads NetworkPolicies from files or directories (recursively,
// *.yaml/*.yml/*.json). Documents of other kinds are skipped, and so are
// List objects' non-policy items.
func LoadPaths(paths ...string) ([]networkingv1.NetworkPolicy, error) {
	var out []networkingv1.NetworkPolicy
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
			pols, err := Parse(b)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			out = append(out, pols...)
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

// Parse decodes every NetworkPolicy found in a (multi-document) YAML or JSON
// blob, including the items of a v1 List.
func Parse(b []byte) ([]networkingv1.NetworkPolicy, error) {
	var out []networkingv1.NetworkPolicy
	for _, doc := range docSeparator.Split(string(b), -1) {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		js, err := yaml.YAMLToJSON([]byte(doc))
		if err != nil {
			return nil, err
		}
		if bytes.Equal(bytes.TrimSpace(js), []byte("null")) {
			continue
		}
		pols, err := decode(js)
		if err != nil {
			return nil, err
		}
		out = append(out, pols...)
	}
	return out, nil
}

func decode(js []byte) ([]networkingv1.NetworkPolicy, error) {
	var tm typeMeta
	if err := json.Unmarshal(js, &tm); err != nil {
		return nil, err
	}
	switch tm.Kind {
	case "NetworkPolicy":
		var np networkingv1.NetworkPolicy
		if err := yaml.UnmarshalStrict(js, &np); err != nil {
			return nil, err
		}
		if np.Namespace == "" {
			np.Namespace = "default"
		}
		return []networkingv1.NetworkPolicy{np}, nil
	case "List", "NetworkPolicyList":
		var out []networkingv1.NetworkPolicy
		for _, item := range tm.Items {
			pols, err := decode(item)
			if err != nil {
				return nil, err
			}
			out = append(out, pols...)
		}
		return out, nil
	default:
		return nil, nil
	}
}

// Marshal renders policies as a multi-document YAML stream.
func Marshal(pols []networkingv1.NetworkPolicy) ([]byte, error) {
	var buf bytes.Buffer
	for i := range pols {
		p := pols[i]
		p.APIVersion = "networking.k8s.io/v1"
		p.Kind = "NetworkPolicy"
		b, err := yaml.Marshal(p)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			buf.WriteString("---\n")
		}
		buf.Write(cleanup(b))
	}
	return buf.Bytes(), nil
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

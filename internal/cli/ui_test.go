package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

func TestPolicyTextKeepsPoliciesAndSkipsOtherFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"a.yaml":   "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: a} # why\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: b}",
		"b.json":   `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"c"}}`,
		"app.yaml": "kind: Deployment\nmetadata: {name: secret-app}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text, err := policyText([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	set, err := policy.Parse([]byte(text))
	if err != nil || len(set.Kubernetes) != 3 {
		t.Fatalf("%v, got %+v from:\n%s", err, set, text)
	}
}

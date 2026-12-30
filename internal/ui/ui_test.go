package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

const denyWeb = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec: {podSelector: {matchLabels: {app: web}}}`

func newServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	pod := func(name string) flow.Endpoint {
		return flow.Endpoint{Kind: flow.KindPod, Namespace: "shop", Workload: name, Labels: map[string]string{"app": name}}
	}
	cfg.Recording = &flow.Recording{Flows: []flow.Flow{
		{Src: pod("api"), Dst: pod("web"), Port: 80, Protocol: "TCP", Count: 5},
		{Src: pod("web"), Dst: flow.Endpoint{Kind: flow.KindExternal, IP: "203.0.113.1", Names: []string{"example.com"}}, Port: 443, Protocol: "TCP"},
	}}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func call(t *testing.T, s *Server, method, path, body string, out any) int {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, path, err, w.Body)
		}
	}
	return w.Code
}

func simulateBody(yaml string) string {
	b, _ := json.Marshal(map[string]string{"policies": yaml})
	return string(b)
}

func TestNothingWithoutTheToken(t *testing.T) {
	s := newServer(t, Config{})
	for _, p := range []string{"/", "/api/state", "/index.html", "/" + strings.Repeat("0", 32) + "/api/state"} {
		if code := call(t, s, http.MethodGet, p, "", nil); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, code)
		}
	}
	if other := newServer(t, Config{}); other.Path() == s.Path() {
		t.Error("two sessions share the token")
	}
	for _, p := range []string{"", "app.js", "style.css"} {
		if code := call(t, s, http.MethodGet, s.Path()+p, "", nil); code != http.StatusOK {
			t.Errorf("GET %q = %d", p, code)
		}
	}
}

func TestState(t *testing.T) {
	s := newServer(t, Config{Policies: denyWeb})
	var st stateResponse
	call(t, s, http.MethodGet, s.Path()+"api/state", "", &st)
	if len(st.Nodes) != 3 || len(st.Connections) != 2 || st.Policies != denyWeb {
		t.Fatalf("state = %+v", st)
	}
	if n := st.Nodes[2]; n.Name != "example.com" || n.Namespace != "" || n.Plain {
		t.Errorf("external node = %+v, want it named after its DNS name", n)
	}
}

func TestSimulate(t *testing.T) {
	s := newServer(t, Config{})
	var res simulateResponse
	if code := call(t, s, http.MethodPost, s.Path()+"api/simulate", simulateBody(denyWeb), &res); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if res.Blocked != 1 || res.Verdicts[0].Blocked != "ingress" || res.Verdicts[0].By[0] != "shop/web" || res.Verdicts[1].Blocked != "" {
		t.Errorf("result = %+v", res)
	}
	if len(res.Open) != 1 || res.Open[0] != "shop/api" {
		t.Errorf("open = %v, want shop/api", res.Open)
	}

	var bad map[string]string
	if code := call(t, s, http.MethodPost, s.Path()+"api/simulate", simulateBody("a: ["), &bad); code != http.StatusUnprocessableEntity || bad["error"] == "" {
		t.Errorf("invalid YAML: status %d, %v", code, bad)
	}
}

func TestFixedPoliciesAlwaysApply(t *testing.T) {
	set, err := policy.Parse([]byte(`
apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
metadata: {name: deny}
spec: {tier: Admin, priority: 1, subject: {namespaces: {}}, ingress: [{action: Deny, from: [{namespaces: {}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, Config{Fixed: set.Admin})
	var res simulateResponse
	call(t, s, http.MethodPost, s.Path()+"api/simulate", simulateBody(""), &res)
	if res.Blocked != 1 {
		t.Errorf("blocked = %d, want 1", res.Blocked)
	}
}

func TestGenerateAllowsEverything(t *testing.T) {
	s := newServer(t, Config{})
	var gen struct{ Policies string }
	call(t, s, http.MethodPost, s.Path()+"api/generate", "{}", &gen)
	var res simulateResponse
	call(t, s, http.MethodPost, s.Path()+"api/simulate", simulateBody(gen.Policies), &res)
	if res.Policies == 0 || res.Blocked != 0 {
		t.Errorf("policies = %d, blocked = %d", res.Policies, res.Blocked)
	}
}

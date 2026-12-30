package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestMarkdownOutput(t *testing.T) {
	for _, cmd := range []string{"simulate", "diff"} {
		out, stderr, err := run(t, cmd, "-f", boutiqueFlows, "-p", boutiqueExisting, "-o", "markdown")
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, stderr)
		}
		for _, want := range []string{"### npadvisor: 2 of 50 observed flows would be blocked", "| `shop/checkout` | `shop/cartservice` | 7070/TCP | ingress |"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output lacks %q:\n%s", cmd, want, out)
			}
		}
	}
}

func TestMarkdownTableIsSafe(t *testing.T) {
	var b bytes.Buffer
	rows := make([][]string, markdownRows+3)
	for i := range rows {
		rows[i] = []string{mdCode("a|b`c\nd")}
	}
	mdTable(&b, []string{"X"}, rows)
	if !strings.Contains(b.String(), "| `a\\|b'c d` |\n") || !strings.Contains(b.String(), "…and 3 more.") {
		t.Errorf("unexpected table:\n%s", b.String())
	}
}

package simulate

import (
	"regexp"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

const dnsChars = "[-a-z0-9_]"

// everyName matches the patterns Cilium takes as "any name": "*", "**.", ...
var everyName = regexp.MustCompile(`^\*+\.?$`)

// fqdnRegexp compiles a matchPattern with Cilium's rules: "*" stays within
// one DNS label, and a leading "**." stands for one or more whole labels.
func fqdnRegexp(pattern string) (*regexp.Regexp, error) {
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	prefix := ""
	if rest := strings.TrimLeft(pattern, "*"); len(pattern)-len(rest) >= 2 && strings.HasPrefix(rest, ".") {
		prefix, pattern = "("+dnsChars+`+\.)+`, rest[1:]
	}
	quoted := regexp.QuoteMeta(pattern)
	quoted = regexp.MustCompile(`(\\\*)+`).ReplaceAllLiteralString(quoted, dnsChars+"*")
	return regexp.Compile("^" + prefix + quoted + "$")
}

// fqdnMatches reports whether any selector matches a name the peer's address
// was resolved from.
func (e *engine) fqdnMatches(policyName string, sels []policy.FQDNSelector, peer flow.Endpoint) bool {
	if len(sels) == 0 || !peer.IsWorld() {
		return false
	}
	if len(peer.Names) == 0 {
		e.unnamed = appendUnique(e.unnamed, policyName)
		return false
	}
	for _, s := range sels {
		if everyName.MatchString(s.MatchPattern) {
			return true
		}
		var re *regexp.Regexp
		if s.MatchPattern != "" {
			var err error
			if re, err = fqdnRegexp(s.MatchPattern); err != nil {
				e.warn("policy %s: invalid matchPattern %q", policyName, s.MatchPattern)
			}
		}
		want := strings.TrimSuffix(strings.ToLower(s.MatchName), ".")
		for _, n := range peer.Names {
			if n == want || (re != nil && re.MatchString(n)) {
				return true
			}
		}
	}
	return false
}

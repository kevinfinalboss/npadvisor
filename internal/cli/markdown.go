package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/diff"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
)

// markdownRows caps each table, so a report fits in a pull request comment.
const markdownRows = 50

var mdText = strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "\r", " ", "\n", " ")

// mdCode renders a value as inline code that is safe inside a table cell.
func mdCode(s string) string {
	return "`" + strings.NewReplacer("`", "'", "|", `\|`, "\r", " ", "\n", " ").Replace(s) + "`"
}

func mdCodes(ss []string) string {
	if len(ss) == 0 {
		return "-"
	}
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = mdCode(s)
	}
	return strings.Join(out, ", ")
}

// mdTable writes at most markdownRows rows and says how many are missing.
func mdTable(out io.Writer, header []string, rows [][]string) {
	fmt.Fprintf(out, "| %s |\n|%s\n", strings.Join(header, " | "), strings.Repeat("---|", len(header)))
	for i, r := range rows {
		if i == markdownRows {
			fmt.Fprintf(out, "\n…and %d more.\n", len(rows)-markdownRows)
			break
		}
		fmt.Fprintf(out, "| %s |\n", strings.Join(r, " | "))
	}
	fmt.Fprintln(out)
}

func mdDetails(out io.Writer, summary string, body func()) {
	fmt.Fprintf(out, "<details><summary>%s</summary>\n\n", summary)
	body()
	fmt.Fprint(out, "</details>\n\n")
}

func mdWarnings(out io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	mdDetails(out, count(len(warnings), "warning"), func() {
		for i, w := range warnings {
			if i == markdownRows {
				fmt.Fprintf(out, "- …and %d more\n", len(warnings)-markdownRows)
				break
			}
			fmt.Fprintf(out, "- %s\n", mdText.Replace(w))
		}
		fmt.Fprintln(out)
	})
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func blockedHeadline(out io.Writer, blocked, flows int) {
	if blocked == 0 {
		fmt.Fprintf(out, "### npadvisor: no observed traffic would be blocked\n\n")
		return
	}
	fmt.Fprintf(out, "### npadvisor: %d of %s would be blocked\n\n", blocked, count(flows, "observed flow"))
}

func blockedTable(out io.Writer, results []simulate.Result) {
	var rows [][]string
	for _, r := range results {
		if !r.Blocked() {
			continue
		}
		side := "ingress"
		if r.Verdict == simulate.BlockedByEgress {
			side = "egress"
		}
		rows = append(rows, []string{
			mdCode(r.Flow.Src.String()), mdCode(r.Flow.Dst.String()),
			fmt.Sprintf("%d/%s", r.Flow.Port, mdText.Replace(r.Flow.Protocol)), side, mdCodes(r.Isolating),
		})
	}
	if len(rows) > 0 {
		mdTable(out, []string{"From", "To", "Port", "Blocked at", "By"}, rows)
	}
}

func markdownReport(out io.Writer, rep *simulate.Report, nPolicies int) {
	blockedHeadline(out, rep.Blocked, len(rep.Results))
	blockedTable(out, rep.Results)
	fmt.Fprintf(out, "%d flows evaluated against %d policies.\n\n", len(rep.Results), nPolicies)
	mdWarnings(out, rep.Warnings)
}

func markdownDiff(out io.Writer, rep *diff.Report, min diff.Severity, nFlows, nPolicies int) {
	blockedHeadline(out, rep.Simulation.Blocked, nFlows)
	blockedTable(out, rep.Simulation.Results)
	if rep.Fixes.Len() > 0 {
		fmt.Fprintf(out, "Policies that allow this traffic can be generated (%d)", rep.Fixes.Len())
		if rep.BlockedAfterFixes > 0 {
			fmt.Fprintf(out, ", except for %s", count(rep.BlockedAfterFixes, "flow"))
		}
		fmt.Fprint(out, ": run `npadvisor diff` with `--fix-output fixes.yaml`.\n\n")
	}

	var rows [][]string
	for _, f := range rep.Findings {
		if f.Severity >= min && f.Kind != diff.BlockedTraffic { // already in the first table
			rows = append(rows, []string{f.Severity.String(), string(f.Kind), mdCode(f.Subject), mdText.Replace(f.Message)})
		}
	}
	if len(rows) > 0 {
		mdDetails(out, count(len(rows), "other finding"), func() {
			mdTable(out, []string{"Severity", "Finding", "Where", "What"}, rows)
		})
	}
	fmt.Fprintf(out, "%d flows compared with %d policies.\n\n", nFlows, nPolicies)
	mdWarnings(out, rep.Warnings)
}

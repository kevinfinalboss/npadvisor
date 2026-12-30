package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
	"github.com/spf13/cobra"
)

func newSimulateCmd() *cobra.Command {
	var (
		flowsPaths  []string
		policyPaths []string
		output      string
		showAll     bool
		failOnBlock bool
		cni         string
		live        bool
		kf          kubeFlags
	)
	cmd := &cobra.Command{
		Use:   "simulate -f flows.json -p policies/",
		Short: "Show which observed flows a set of policies would block",
		Long: `Evaluates every recorded flow against the given NetworkPolicies using the
Kubernetes semantics (pod isolation, policyTypes defaulting, pod/namespace
selectors, ipBlocks, ports, endPort and named ports) and reports what would be
dropped, and by which side.

With Cilium semantics (--cni cilium, automatic for Hubble recordings), Cilium's
behaviour is applied as well (ipBlock never matches pods, nodes, the apiserver
or the ingress proxy) and CiliumNetworkPolicies / CiliumClusterwideNetworkPolicies
are evaluated: endpoint selectors, entities, CIDR sets, ports, deny rules and
default-deny semantics, and toFQDNs if the recording has DNS names. Cluster
admin policies (ClusterNetworkPolicy, AdminNetworkPolicy,
BaselineAdminNetworkPolicy) are evaluated in their tiers. Features that can't be evaluated are reported.`,
		Example: `  # what breaks if I apply what I'm about to commit?
  npadvisor simulate -f flows.json -p policies/

  # what do the policies already in the cluster block?
  npadvisor simulate -f flows.json --live

  # in CI: fail the pipeline if a change blocks observed traffic
  npadvisor simulate -f flows.json -p k8s/netpol/ --fail-on-block`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rec, err := flow.LoadAll(flowsPaths...)
			if err != nil {
				return err
			}
			pols, err := loadPolicies(cmd, policyPaths, live, &kf)
			if err != nil {
				return err
			}
			cilium, err := resolveCNI(cni, rec, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			rep, err := simulate.Run(rec.Flows, pols, simulate.Options{Cilium: cilium})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch output {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if err := enc.Encode(rep); err != nil {
					return err
				}
			case "markdown":
				markdownReport(out, rep, pols.Len())
			case "table", "":
				printReport(out, rep, pols.Len(), showAll)
			default:
				return fmt.Errorf("unknown output format %q (table, markdown, json)", output)
			}
			if failOnBlock && rep.Blocked > 0 {
				return &exitError{code: 2}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVarP(&flowsPaths, "flows", "f", nil, "recordings made with npadvisor record; repeat to merge several (required)")
	cmd.Flags().StringSliceVarP(&policyPaths, "policies", "p", nil, "policy files or directories (repeatable); NetworkPolicy, Cilium policies and cluster admin policies")
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table, markdown (for pull request comments) or json")
	cmd.Flags().BoolVar(&showAll, "all", false, "list allowed flows too, not only blocked ones")
	cmd.Flags().BoolVar(&failOnBlock, "fail-on-block", false, "exit with code 2 if any observed flow would be blocked")
	cmd.Flags().StringVar(&cni, "cni", "auto", cniFlagHelp)
	cmd.Flags().BoolVar(&live, "live", false, "also evaluate the policies currently in the cluster")
	kf.register(cmd)
	_ = cmd.MarkFlagRequired("flows")
	return cmd
}

func printReport(out io.Writer, rep *simulate.Report, nPolicies int, showAll bool) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "VERDICT\tSOURCE\tDESTINATION\tPORT\tPOLICIES")
	listed := 0
	for _, r := range rep.Results {
		if !r.Blocked() && !showAll {
			continue
		}
		listed++
		pols := r.Isolating
		if !r.Blocked() {
			pols = r.AllowedBy
		}
		polStr := strings.Join(pols, ",")
		if polStr == "" {
			polStr = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%s\t%s\n",
			verdictLabel(r.Verdict), r.Flow.Src, r.Flow.Dst, r.Flow.Port, r.Flow.Protocol, polStr)
	}
	if listed > 0 {
		tw.Flush()
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d flows evaluated against %d policies: %d allowed, %d blocked\n",
		len(rep.Results), nPolicies, rep.Allowed, rep.Blocked)
	for _, w := range rep.Warnings {
		fmt.Fprintln(out, "warning:", w)
	}
}

func verdictLabel(v simulate.Verdict) string {
	switch v {
	case simulate.BlockedByEgress:
		return "BLOCKED (egress)"
	case simulate.BlockedByIngress:
		return "BLOCKED (ingress)"
	default:
		return "allowed"
	}
}

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/diff"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	opts := diff.DefaultOptions()
	var (
		flowsPaths  []string
		policyPaths []string
		live        bool
		kf          kubeFlags
		cni         string
		output      string
		minSev      string
		failOn      string
		fixOut      string
	)
	cmd := &cobra.Command{
		Use:   "diff -f flows.json (-p policies/ | --live)",
		Short: "Compare existing policies with real traffic: breakage, gaps, unused and overly broad rules",
		Long: `Compares the policies you have (files, or the cluster's with --live) with the
traffic that was recorded, and reports:

  high    blocked-traffic       observed flows the policies would drop
  medium  unprotected-workload  workloads no policy isolates on ingress
  medium  broad-rule            rules allowing much more than what was seen
                                (any peer, every pod, the internet, all ports)
  low     unprotected-workload  workloads no policy isolates on egress
  low     unused-rule           rules no observed flow used
  low     missed-cronjob        CronJobs that didn't run during the recording
  info    silent-workload       workloads without any recorded traffic
  info    rare-traffic          flows seen only once or twice

For blocked traffic it also writes additive fix policies (--fix-output). Each
fix only declares the direction it repairs, so applying it never isolates
anything that is open today; the fixes are verified by simulation.

Unused and broad findings are only as good as the recording: record long
enough to cover cron jobs, failover paths and batch windows.`,
		Example: `  # audit what is deployed right now against an hour of traffic
  npadvisor diff -f flows.json --live

  # review a policy change before merging it, and fail CI on breakage
  npadvisor diff -f flows.json -p k8s/netpol/ --fail-on high

  # write fixes for whatever the current policies block
  npadvisor diff -f flows.json --live --fix-output fixes.yaml`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rec, err := flow.LoadAll(flowsPaths...)
			if err != nil {
				return err
			}
			pols, err := loadPolicies(cmd, policyPaths, live, &kf)
			if err != nil {
				return err
			}
			if opts.Simulate.Cilium, err = resolveCNI(cni, rec, cmd.ErrOrStderr()); err != nil {
				return err
			}
			min, err := diff.ParseSeverity(minSev)
			if err != nil {
				return err
			}
			opts.Workloads = rec.Workloads
			rep, err := diff.Run(rec.Flows, pols, opts)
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
				markdownDiff(out, rep, min, len(rec.Flows), pols.Len())
			case "text", "":
				printDiff(out, rep, min, len(rec.Flows), pols.Len())
			default:
				return fmt.Errorf("unknown output format %q (text, markdown, json)", output)
			}

			if fixOut != "" && rep.Fixes.Len() > 0 {
				b, err := policy.Marshal(rep.Fixes)
				if err != nil {
					return err
				}
				if err := os.WriteFile(fixOut, b, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d fix policies to %s\n", rep.Fixes.Len(), fixOut)
			}

			if failOn != "" {
				sev, err := diff.ParseSeverity(failOn)
				if err != nil {
					return err
				}
				if n := rep.Count(sev); n > 0 {
					return &exitError{code: 2, msg: fmt.Sprintf("%d findings at severity %s or above", n, sev)}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVarP(&flowsPaths, "flows", "f", nil, "recordings made with npadvisor record; repeat to merge several (required)")
	cmd.Flags().StringSliceVarP(&policyPaths, "policies", "p", nil, "policy files or directories (repeatable)")
	cmd.Flags().BoolVar(&live, "live", false, "read the policies currently in the cluster")
	cmd.Flags().StringVar(&cni, "cni", "auto", cniFlagHelp)
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text, markdown (for pull request comments) or json")
	cmd.Flags().StringVar(&minSev, "min-severity", "low", "hide findings below this severity: info, low, medium, high")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 2 if there are findings at this severity or above")
	cmd.Flags().StringVar(&fixOut, "fix-output", "", "write additive policies that allow the blocked traffic to this file")
	cmd.Flags().StringSliceVarP(&opts.Namespaces, "namespace", "n", nil, "only check these namespaces for unprotected workloads")
	cmd.Flags().StringSliceVar(&opts.ExcludeNamespaces, "exclude-namespace", opts.ExcludeNamespaces, "namespaces skipped by the unprotected-workload check")
	kf.register(cmd)
	_ = cmd.MarkFlagRequired("flows")
	return cmd
}

func printDiff(out io.Writer, rep *diff.Report, min diff.Severity, nFlows, nPolicies int) {
	counts := map[diff.Severity]int{}
	shown := 0
	for _, f := range rep.Findings {
		counts[f.Severity]++
		if f.Severity < min {
			continue
		}
		shown++
		fmt.Fprintf(out, "[%s] %s  %s\n", strings.ToUpper(f.Severity.String()), f.Kind, f.Subject)
		fmt.Fprintf(out, "    %s\n", f.Message)
		for _, d := range f.Detail {
			fmt.Fprintf(out, "    - %s\n", d)
		}
	}
	if shown > 0 {
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d flows vs %d policies: %d high, %d medium, %d low\n",
		nFlows, nPolicies, counts[diff.High], counts[diff.Medium], counts[diff.Low])
	if rep.Fixes.Len() > 0 {
		fmt.Fprintf(out, "%d fix policies would allow the blocked traffic (%d flows still blocked with them applied); write them with --fix-output\n",
			rep.Fixes.Len(), rep.BlockedAfterFixes)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintln(out, "warning:", w)
	}
}

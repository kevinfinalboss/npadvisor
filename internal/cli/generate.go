package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/kevinfinalboss/npadvisor/pkg/coverage"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/generate"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/spf13/cobra"
)

func newGenerateCmd() *cobra.Command {
	opts := generate.DefaultOptions()
	var (
		flowsPaths  []string
		outDir, cni string
	)
	cmd := &cobra.Command{
		Use:   "generate -f flows.json",
		Short: "Generate least-privilege NetworkPolicies from recorded flows",
		Example: `  # print all policies
  npadvisor generate -f flows.json

  # one file per namespace, only the shop namespace, no default-deny
  npadvisor generate -f flows.json -n shop --default-deny=false -o policies/`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rec, err := flow.LoadAll(flowsPaths...)
			if err != nil {
				return err
			}
			if opts.Cilium, err = resolveCNI(cni, rec, cmd.ErrOrStderr()); err != nil {
				return err
			}
			res, err := generate.Generate(rec.Flows, opts)
			if err != nil {
				return err
			}
			for _, w := range res.Warnings {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
			// Only namespaces that got policies are at risk.
			covered := map[string]bool{}
			for _, p := range res.Policies.Kubernetes {
				covered[p.Namespace] = true
			}
			cov := coverage.Analyze(rec.Flows, rec.Workloads, func(ns string) bool { return covered[ns] })
			for _, w := range cov.Warnings() {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
			if outDir == "" {
				b, err := policy.Marshal(res.Policies)
				if err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write(b)
				return err
			}
			return writePerNamespace(outDir, res.Policies, cmd)
		},
	}
	cmd.Flags().StringSliceVarP(&flowsPaths, "flows", "f", nil, "recordings made with npadvisor record; repeat to merge several (required)")
	cmd.Flags().StringVarP(&outDir, "output-dir", "o", "", "write one <namespace>.yaml per namespace into this directory instead of stdout")
	cmd.Flags().StringSliceVarP(&opts.Namespaces, "namespace", "n", nil, "only generate policies for these namespaces (repeatable)")
	cmd.Flags().StringSliceVar(&opts.ExcludeNamespaces, "exclude-namespace", opts.ExcludeNamespaces, "never generate policies for these namespaces unless named with --namespace")
	cmd.Flags().BoolVar(&opts.DefaultDeny, "default-deny", opts.DefaultDeny, "add a default-deny-all policy per namespace")
	cmd.Flags().IntVar(&opts.ExternalPrefixLen, "external-prefix", opts.ExternalPrefixLen, "group external IPv4 destinations into ipBlocks of this prefix length")
	cmd.Flags().IntVar(&opts.CollapseExternal, "collapse-external", opts.CollapseExternal, "collapse a workload's public peers into one internet ipBlock when there are more than this many (0 disables)")
	cmd.Flags().BoolVar(&opts.FQDN, "fqdn", opts.FQDN, "with Cilium semantics, allow egress by DNS name (toFQDNs) where the recording has it, instead of by IP")
	cmd.Flags().StringVar(&cni, "cni", "auto", cniFlagHelp)
	cmd.Flags().IntVar(&opts.ExternalPrefixLen6, "external-prefix6", opts.ExternalPrefixLen6, "same as --external-prefix for IPv6")
	_ = cmd.MarkFlagRequired("flows")
	return cmd
}

func writePerNamespace(dir string, pols *policy.Set, cmd *cobra.Command) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	byNS := map[string]*policy.Set{}
	get := func(ns string) *policy.Set {
		if byNS[ns] == nil {
			byNS[ns] = &policy.Set{}
		}
		return byNS[ns]
	}
	for _, p := range pols.Kubernetes {
		s := get(p.Namespace)
		s.Kubernetes = append(s.Kubernetes, p)
	}
	for _, p := range pols.Cilium {
		s := get(p.Metadata.Namespace)
		s.Cilium = append(s.Cilium, p)
	}
	nss := make([]string, 0, len(byNS))
	for ns := range byNS {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	for _, ns := range nss {
		b, err := policy.Marshal(byNS[ns])
		if err != nil {
			return err
		}
		path := filepath.Join(dir, ns+".yaml")
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s (%d policies)\n", path, byNS[ns].Len())
	}
	return nil
}

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/generate"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/spf13/cobra"
	networkingv1 "k8s.io/api/networking/v1"
)

func newGenerateCmd() *cobra.Command {
	opts := generate.DefaultOptions()
	var flowsPath, outDir string
	cmd := &cobra.Command{
		Use:   "generate -f flows.json",
		Short: "Generate least-privilege NetworkPolicies from recorded flows",
		Example: `  # print all policies
  npadvisor generate -f flows.json

  # one file per namespace, only the shop namespace, no default-deny
  npadvisor generate -f flows.json -n shop --default-deny=false -o policies/`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rec, err := flow.Load(flowsPath)
			if err != nil {
				return err
			}
			res, err := generate.Generate(rec.Flows, opts)
			if err != nil {
				return err
			}
			for _, w := range res.Warnings {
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
	cmd.Flags().StringVarP(&flowsPath, "flows", "f", "", "recording produced by `npadvisor record` (required)")
	cmd.Flags().StringVarP(&outDir, "output-dir", "o", "", "write one <namespace>.yaml per namespace into this directory instead of stdout")
	cmd.Flags().StringSliceVarP(&opts.Namespaces, "namespace", "n", nil, "only generate policies for these namespaces (repeatable)")
	cmd.Flags().StringSliceVar(&opts.ExcludeNamespaces, "exclude-namespace", opts.ExcludeNamespaces, "never generate policies for these namespaces unless named with --namespace")
	cmd.Flags().BoolVar(&opts.DefaultDeny, "default-deny", opts.DefaultDeny, "add a default-deny-all policy per namespace")
	cmd.Flags().IntVar(&opts.ExternalPrefixLen, "external-prefix", opts.ExternalPrefixLen, "group external IPv4 destinations into ipBlocks of this prefix length")
	cmd.Flags().IntVar(&opts.ExternalPrefixLen6, "external-prefix6", opts.ExternalPrefixLen6, "same as --external-prefix for IPv6")
	_ = cmd.MarkFlagRequired("flows")
	return cmd
}

func writePerNamespace(dir string, pols []networkingv1.NetworkPolicy, cmd *cobra.Command) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	byNS := map[string][]networkingv1.NetworkPolicy{}
	for _, p := range pols {
		byNS[p.Namespace] = append(byNS[p.Namespace], p)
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
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s (%d policies)\n", path, len(byNS[ns]))
	}
	return nil
}

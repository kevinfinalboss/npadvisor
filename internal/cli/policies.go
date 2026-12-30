package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/spf13/cobra"
)

// loadPolicies reads policy files and, with live, the cluster's policies.
func loadPolicies(cmd *cobra.Command, paths []string, live bool, kf *kubeFlags) (*policy.Set, error) {
	if len(paths) == 0 && !live {
		return nil, fmt.Errorf("give policy files with -p, or --live to read them from the cluster")
	}
	set := &policy.Set{}
	if len(paths) > 0 {
		files, err := policy.LoadPaths(paths...)
		if err != nil {
			return nil, err
		}
		set.Add(files)
	}
	if live {
		kc, err := kf.client()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), time.Minute)
		defer cancel()
		lp, warnings, err := kc.LivePolicies(ctx)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "read %d NetworkPolicies, %d Cilium policies and %d cluster admin policies from context %q\n",
			len(lp.Kubernetes), len(lp.Cilium), len(lp.Admin), kc.Context)
		for _, w := range warnings {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
		}
		set.Add(lp)
	}
	return set, nil
}

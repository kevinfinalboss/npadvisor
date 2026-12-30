package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kevinfinalboss/npadvisor/internal/ui"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/spf13/cobra"
)

func newUICmd() *cobra.Command {
	var (
		flowsPaths  []string
		policyPaths []string
		live        bool
		kf          kubeFlags
		cni         string
		addr        string
	)
	cmd := &cobra.Command{
		Use:   "ui -f flows.json",
		Short: "Explore the recorded traffic on a map and try policy changes in the browser",
		Long: `Serves a page on this machine with a map of who talks to whom, and an editor
for the policies: the map shows what each change would block as you type.

Nothing is written to the cluster or to your files; download the policies
from the page to keep them. The page works offline and only answers at the
address printed, which holds a random token. Stop it with Ctrl-C.`,
		Example: `  # look at the traffic, and start from generated policies
  npadvisor ui -f flows.json

  # try changes to the policies in Git, or to the ones in the cluster
  npadvisor ui -f flows.json -p k8s/netpol/
  npadvisor ui -f flows.json --live`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			errOut := cmd.ErrOrStderr()
			rec, err := flow.LoadAll(flowsPaths...)
			if err != nil {
				return err
			}
			cfg := ui.Config{Recording: rec}
			if cfg.Cilium, err = resolveCNI(cni, rec, errOut); err != nil {
				return err
			}
			if cfg.Policies, err = policyText(policyPaths); err != nil {
				return err
			}
			if live {
				set, err := loadPolicies(cmd, nil, true, &kf)
				if err != nil {
					return err
				}
				b, err := policy.Marshal(set)
				if err != nil {
					return err
				}
				cfg.Policies = joinDocs(cfg.Policies, string(b))
				cfg.Fixed = set.Admin
			}
			srv, err := ui.New(cfg)
			if err != nil {
				return err
			}

			l, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}
			if a, ok := l.Addr().(*net.TCPAddr); ok && !a.IP.IsLoopback() {
				fmt.Fprintln(errOut, "warning: listening beyond this machine, without encryption: anyone who sees the address can read the recording")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Open http://%s%s\n", l.Addr(), srv.Path())
			fmt.Fprintln(errOut, "Press Ctrl-C to stop.")

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = hs.Shutdown(sctx)
			}()
			if err := hs.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVarP(&flowsPaths, "flows", "f", nil, "recordings made with npadvisor record; repeat to merge several (required)")
	cmd.Flags().StringSliceVarP(&policyPaths, "policies", "p", nil, "policy files or directories to start from (repeatable)")
	cmd.Flags().BoolVar(&live, "live", false, "start from the policies currently in the cluster")
	cmd.Flags().StringVar(&cni, "cni", "auto", cniFlagHelp)
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:0", "address to listen on (port 0 picks a free one)")
	kf.register(cmd)
	_ = cmd.MarkFlagRequired("flows")
	return cmd
}

// policyText joins the files into one YAML stream, keeping their comments.
// Files without policies are left out.
func policyText(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", nil
	}
	files, err := policy.ReadFiles(paths...)
	if err != nil {
		return "", err
	}
	text := ""
	for _, f := range files {
		set, err := policy.Parse(f.Data)
		if err != nil {
			return "", fmt.Errorf("%s: %w", f.Path, err)
		}
		if set.Len() == 0 {
			continue
		}
		body := strings.TrimPrefix(strings.TrimSpace(string(f.Data)), "---\n")
		text = joinDocs(text, "# "+f.Path+"\n"+body+"\n")
	}
	return text, nil
}

func joinDocs(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "---\n" + b
}

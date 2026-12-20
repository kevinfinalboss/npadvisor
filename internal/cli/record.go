package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/kube"
	"github.com/kevinfinalboss/npadvisor/pkg/record"
	"github.com/spf13/cobra"
)

type kubeFlags struct {
	kubeconfig string
	context    string
}

func (k *kubeFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&k.kubeconfig, "kubeconfig", "", "path to the kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	cmd.Flags().StringVar(&k.context, "context", "", "kubeconfig context to use")
}

func (k *kubeFlags) client() (*kube.Client, error) {
	return kube.NewClient(kube.Config{Kubeconfig: k.kubeconfig, Context: k.context})
}

func newRecordCmd() *cobra.Command {
	var (
		kf             kubeFlags
		source         string
		duration       time.Duration
		output         string
		namespaces     []string
		hubbleAddr     string
		hubbleNS       string
		hubbleSvc      string
		includeDropped bool
		noEnrich       bool
	)
	cmd := &cobra.Command{
		Use:   "record -o flows.json",
		Short: "Record live traffic in the cluster into a flows file",
		Long: `Watches connections between workloads for a while and writes them, aggregated
per workload, port and protocol, to a file that generate, simulate and diff read.

Sources:
  hubble  Reads Cilium's Hubble Relay. Nothing is installed in the cluster:
          npadvisor port-forwards to the relay service by itself. Requires
          Cilium with Hubble and Hubble Relay enabled.

Only connection initiations are recorded (TCP SYN, non-reply UDP/SCTP), so each
connection counts once in the client -> server direction. Traffic from the local
node to pods (kubelet probes) is ignored, since CNIs always allow it, and flows
already dropped by current policies are skipped unless --include-dropped.

Press Ctrl-C to stop early; what was recorded so far is saved.`,
		Example: `  # record 30 minutes of the shop namespace
  npadvisor record -n shop --duration 30m -o flows.json

  # whole cluster, relay already reachable (e.g. cilium hubble port-forward)
  npadvisor record --hubble-addr localhost:4245 --duration 1h -o flows.json`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if source != "hubble" {
				return fmt.Errorf("unknown source %q (supported: hubble)", source)
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			errOut := cmd.ErrOrStderr()

			needKube := hubbleAddr == "" || !noEnrich
			var kc *kube.Client
			if needKube {
				var err error
				if kc, err = kf.client(); err != nil {
					return err
				}
			}

			addr := hubbleAddr
			if addr == "" {
				fwdCtx, stopFwd := context.WithCancel(context.Background())
				defer stopFwd()
				var err error
				addr, err = kc.PortForwardService(fwdCtx, hubbleNS, hubbleSvc, 0)
				if err != nil {
					return fmt.Errorf("port-forward to hubble relay (%s/%s): %w\nis Hubble Relay enabled? (cilium hubble enable --relay)", hubbleNS, hubbleSvc, err)
				}
				fmt.Fprintf(errOut, "connected to hubble relay %s/%s via %s\n", hubbleNS, hubbleSvc, addr)
			}

			agg := flow.NewAggregator()
			stats := &record.Stats{}
			src := record.NewHubbleSource(record.HubbleOptions{
				Addr:           addr,
				Namespaces:     namespaces,
				IncludeDropped: includeDropped,
			})

			runCtx := ctx
			if duration > 0 {
				var stop context.CancelFunc
				runCtx, stop = context.WithTimeout(ctx, duration)
				defer stop()
			}
			start := time.Now()
			scope := "all namespaces"
			if len(namespaces) > 0 {
				scope = fmt.Sprintf("namespaces %v", namespaces)
			}
			fmt.Fprintf(errOut, "recording %s for %s (Ctrl-C to stop early)...\n", scope, durationLabel(duration))

			done := make(chan error, 1)
			go func() { done <- src.Run(runCtx, agg, stats) }()
			tick := time.NewTicker(10 * time.Second)
			defer tick.Stop()
			var runErr error
		loop:
			for {
				select {
				case runErr = <-done:
					break loop
				case <-tick.C:
					fmt.Fprintf(errOut, "  %s elapsed: %d flows seen, %d connections recorded, %d distinct flows\n",
						time.Since(start).Truncate(time.Second), stats.Seen, stats.Recorded, agg.Len())
				}
			}
			end := time.Now()
			if runErr != nil && agg.Len() == 0 {
				return runErr
			}
			if runErr != nil {
				fmt.Fprintln(errOut, "warning: stream ended with an error, saving what was recorded:", runErr)
			}

			rec := agg.Recording(clusterName(kc), start, end)
			rec.Source = source
			if kc != nil && !noEnrich {
				// Use a fresh context: the recording one may be cancelled.
				enrichCtx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
				en := record.NewEnricher(kc.Clientset)
				rec.Flows = en.Enrich(enrichCtx, rec.Flows)
				stop()
				for _, w := range en.Warnings {
					fmt.Fprintln(errOut, "warning:", w)
				}
			}
			if err := flow.Save(output, rec); err != nil {
				return err
			}
			printStats(errOut, stats)
			fmt.Fprintf(errOut, "wrote %s: %d distinct flows from %d connections in %s\n",
				output, len(rec.Flows), stats.Recorded, end.Sub(start).Truncate(time.Second))
			return nil
		},
	}
	kf.register(cmd)
	cmd.Flags().StringVar(&source, "source", "hubble", "where to read traffic from: hubble")
	cmd.Flags().DurationVarP(&duration, "duration", "d", 10*time.Minute, "how long to record (0 = until Ctrl-C)")
	cmd.Flags().StringVarP(&output, "output", "o", "flows.json", "file to write")
	cmd.Flags().StringSliceVarP(&namespaces, "namespace", "n", nil, "only record flows with a pod in these namespaces (repeatable)")
	cmd.Flags().StringVar(&hubbleAddr, "hubble-addr", "", "Hubble Relay address; empty port-forwards to the relay service automatically")
	cmd.Flags().StringVar(&hubbleNS, "hubble-namespace", "kube-system", "namespace of the Hubble Relay service")
	cmd.Flags().StringVar(&hubbleSvc, "hubble-service", "hubble-relay", "name of the Hubble Relay service")
	cmd.Flags().BoolVar(&includeDropped, "include-dropped", false, "also record flows that current policies drop")
	cmd.Flags().BoolVar(&noEnrich, "no-enrich", false, "don't look pods up in the API for full labels and named ports")
	return cmd
}

func durationLabel(d time.Duration) string {
	if d == 0 {
		return "until interrupted"
	}
	return d.String()
}

func clusterName(kc *kube.Client) string {
	if kc == nil {
		return ""
	}
	return kc.Context
}

func printStats(out interface{ Write([]byte) (int, error) }, s *record.Stats) {
	if len(s.Skipped) == 0 {
		return
	}
	reasons := make([]string, 0, len(s.Skipped))
	for r := range s.Skipped {
		reasons = append(reasons, string(r))
	}
	sort.Strings(reasons)
	fmt.Fprintf(out, "%d flows seen, %d recorded; skipped:\n", s.Seen, s.Recorded)
	for _, r := range reasons {
		fmt.Fprintf(out, "  %8d  %s\n", s.Skipped[record.SkipReason(r)], r)
	}
}

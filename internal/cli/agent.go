package cli

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/kevinfinalboss/npadvisor/internal/agent"
	"github.com/spf13/cobra"
)

// newAgentCmd is the node-side agent used by `record --source conntrack`.
// It is hidden: users never run it directly.
func newAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Node agent used by record (internal)",
		Hidden: true,
	}
	var existing bool
	ct := &cobra.Command{
		Use:   "conntrack",
		Short: "Print the node's new (and existing) connections as JSON lines",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return agent.RunConntrack(ctx, cmd.OutOrStdout(), existing)
		},
	}
	ct.Flags().BoolVar(&existing, "existing", true, "also print connections already in the table at startup")
	cmd.AddCommand(ct)
	return cmd
}

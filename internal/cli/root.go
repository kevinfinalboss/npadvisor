// Package cli wires the npadvisor commands.
package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// Set at build time with -ldflags "-X github.com/kevinfinalboss/npadvisor/internal/cli.version=...".
var version = "dev"

// exitError carries a specific process exit code (e.g. blocked flows in CI).
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	root := newRoot()
	if err := root.Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.msg != "" {
				fmt.Fprintln(os.Stderr, ee.msg)
			}
			return ee.code
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func newRoot() *cobra.Command {
	// Invoked as a kubectl plugin the binary is called kubectl-npadvisor.
	use := "npadvisor"
	if strings.HasPrefix(filepath.Base(os.Args[0]), "kubectl-") {
		use = "kubectl npadvisor"
	}
	root := &cobra.Command{
		Use:           use,
		Short:         "Discover who talks to whom in your cluster and build NetworkPolicies safely",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}
	root.AddCommand(newRecordCmd(), newGenerateCmd(), newSimulateCmd(), newDiffCmd(), newAgentCmd())
	return root
}

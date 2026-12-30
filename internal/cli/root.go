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
	root := &cobra.Command{
		Use:           "npadvisor",
		Short:         "Discover who talks to whom in your cluster and build NetworkPolicies safely",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}
	// Invoked as a kubectl plugin the binary is called kubectl-npadvisor:
	// show "kubectl npadvisor" in usage and examples.
	if strings.HasPrefix(filepath.Base(os.Args[0]), "kubectl-") {
		root.Annotations = map[string]string{cobra.CommandDisplayNameAnnotation: "kubectl npadvisor"}
	}
	root.AddCommand(newRecordCmd(), newGenerateCmd(), newSimulateCmd(), newDiffCmd(), newUICmd(), newAgentCmd())
	if root.Annotations != nil {
		for _, c := range root.Commands() {
			c.Example = strings.ReplaceAll(c.Example, "  npadvisor ", "  kubectl npadvisor ")
		}
	}
	return root
}

//go:build !linux

package agent

import (
	"context"
	"errors"
	"io"
)

// RunConntrack is only available on Linux, where the agent runs.
func RunConntrack(context.Context, io.Writer, bool) error {
	return errors.New("the conntrack agent only runs on Linux nodes")
}

package cli

import (
	"fmt"
	"io"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
)

// resolveCNI turns --cni into "generic" or "cilium". "auto" picks Cilium
// semantics when the recording came from Hubble.
func resolveCNI(flag string, rec *flow.Recording, errOut io.Writer) (cilium bool, err error) {
	switch flag {
	case "generic":
		return false, nil
	case "cilium":
		return true, nil
	case "auto", "":
		if rec.Source == "hubble" {
			fmt.Fprintln(errOut, "recording comes from Hubble: using Cilium semantics (override with --cni generic)")
			return true, nil
		}
		return false, nil
	default:
		return false, fmt.Errorf("unknown --cni %q (auto, generic, cilium)", flag)
	}
}

const cniFlagHelp = "CNI semantics: auto (Cilium if the recording came from Hubble), generic or cilium"

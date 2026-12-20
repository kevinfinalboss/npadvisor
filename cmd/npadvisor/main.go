package main

import (
	"os"

	"github.com/kevinfinalboss/npadvisor/internal/cli"

	// kubeconfig auth providers (OIDC) besides exec plugins, as kubectl has.
	_ "k8s.io/client-go/plugin/pkg/client/auth"
)

func main() {
	os.Exit(cli.Execute())
}

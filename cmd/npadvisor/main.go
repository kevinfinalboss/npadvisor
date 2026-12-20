package main

import (
	"os"

	"github.com/kevinfinalboss/npadvisor/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}

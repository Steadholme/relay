package main

import (
	"fmt"
	"os"

	"github.com/QuantumNous/new-api/router"
)

func main() {
	raw, err := router.GenerateNewAPIAuthzArtifact()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(raw); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

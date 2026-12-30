package main

import (
	"context"
	"flag"
	"fmt"
	"os"
)

func main() {
	repository := flag.String("repo", ".", "recon repository root")
	source := flag.String("source", "", "pinned Prowler source directory; fetched into .tmp when empty")
	bridge := flag.String("bridge", "hack/gen-prowler/export.py", "argparse export bridge")
	check := flag.Bool("check", false, "fail when checked-in artifacts have drifted")
	catalogOnly := flag.Bool("catalog", false, "write only the check catalogue, which images and releases embed")
	flag.Parse()

	if err := Generate(context.Background(), Options{
		RepositoryRoot: *repository,
		SourceDir:      *source,
		BridgePath:     *bridge,
		Check:          *check,
		Catalog:        *catalogOnly,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch {
	case *catalogOnly:
		fmt.Println("generated the Prowler check catalogue")
	case *check:
		fmt.Println("Prowler generated artifacts are current")
	default:
		fmt.Println("generated the Prowler provider schemas")
	}
}

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bestony/sshc/internal/docsgen"
)

const (
	exitOK           = 0
	exitFailed       = 1
	exitInvalidUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("docsgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", "", "docs project root directory (e.g. docs)")
	checkOnly := fs.Bool("check", false, "verify generated files match source without writing")
	dryRun := fs.Bool("dry-run", false, "preview planned file changes without touching disk")

	if err := fs.Parse(args); err != nil {
		return exitInvalidUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitInvalidUsage
	}
	if strings.TrimSpace(*outDir) == "" {
		_, _ = fmt.Fprintln(stderr, "missing required --out directory")
		return exitInvalidUsage
	}
	if *checkOnly && *dryRun {
		_, _ = fmt.Fprintln(stderr, "--check and --dry-run cannot be used together")
		return exitInvalidUsage
	}

	plan, err := docsgen.Plan()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "docsgen plan failed: %v\n", err)
		return exitFailed
	}

	if *checkOnly {
		drift, err := docsgen.Check(*outDir, plan)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "docsgen check failed: %v\n", err)
			return exitFailed
		}
		if drift.HasDrift() {
			_, _ = fmt.Fprint(stderr, drift.Format())
			_, _ = fmt.Fprintln(stderr, "reference docs are out of sync; run `go run ./cmd/docsgen --out docs` to update")
			return exitFailed
		}
		_, _ = fmt.Fprintf(stdout, "docsgen check passed (%d files in sync)\n", len(plan.Files))
		return exitOK
	}

	report, err := docsgen.Apply(*outDir, plan, *dryRun)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "docsgen apply failed: %v\n", err)
		return exitFailed
	}
	mode := "wrote"
	if report.DryRun {
		mode = "dry-run"
	}
	_, _ = fmt.Fprintf(
		stdout,
		"docsgen %s: created=%d updated=%d unchanged=%d deleted=%d\n",
		mode,
		len(report.Created),
		len(report.Updated),
		len(report.Unchanged),
		len(report.Deleted),
	)
	return exitOK
}

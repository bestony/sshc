package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/bestony/sshc/internal/schema"
)

func main() {
	data, err := schema.GenerateV1()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate v1 schema: %v\n", err)
		os.Exit(1)
	}
	outPath := filepath.Join("embedded", "v1.json")
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "create embedded dir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
		os.Exit(1)
	}
}

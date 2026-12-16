package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDocsgenCLIExitCodesAndModes(t *testing.T) {
	// Exit 2 on invalid usage.
	cases := [][]string{
		{},
		{"--unknown"},
		{"--out", "docs", "extra"},
		{"--out", "docs", "--check", "--dry-run"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != exitInvalidUsage {
			t.Fatalf("run(%v) exit=%d want=%d stderr=%q", args, code, exitInvalidUsage, stderr.String())
		}
	}

	outDir := filepath.Join(t.TempDir(), "docs")

	// Dry-run returns 0 and creates nothing.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--out", outDir, "--dry-run"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("dry-run exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dry-run") {
		t.Fatalf("expected dry-run summary, got %q", stdout.String())
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create %s", outDir)
	}

	// Check fails with exit 1 before generation.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--out", outDir, "--check"}, &stdout, &stderr); code != exitFailed {
		t.Fatalf("check before generate exit=%d want=%d", code, exitFailed)
	}
	if !strings.Contains(stderr.String(), "missing:") {
		t.Fatalf("expected missing file report in stderr, got %q", stderr.String())
	}

	// Generate returns 0.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--out", outDir}, &stdout, &stderr); code != exitOK {
		t.Fatalf("generate exit=%d stderr=%q", code, stderr.String())
	}

	// Check passes with exit 0 right after generation.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--out", outDir, "--check"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("check after generate exit=%d stderr=%q", code, stderr.String())
	}

	// Mutating one generated file makes --check return exit 1.
	target := filepath.Join(outDir, "src/content/docs/zh-cn/reference/exit-codes.mdx")
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, append(raw, []byte("drift\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--out", outDir, "--check"}, &stdout, &stderr); code != exitFailed {
		t.Fatalf("check after drift exit=%d want=%d", code, exitFailed)
	}
	if !strings.Contains(stderr.String(), "modified: src/content/docs/zh-cn/reference/exit-codes.mdx") {
		t.Fatalf("expected modified path in stderr, got %q", stderr.String())
	}
}

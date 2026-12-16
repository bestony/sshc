package docsgen

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

var managedReferenceDirs = []string{
	"src/content/docs/en/reference",
	"src/content/docs/zh-cn/reference",
}

// ApplyReport summarizes planned or applied filesystem mutations.
type ApplyReport struct {
	DryRun    bool
	Created   []string
	Updated   []string
	Unchanged []string
	Deleted   []string
}

// DriftReport enumerates out-of-sync files detected by Check.
type DriftReport struct {
	Missing      []string
	Extra        []string
	Modified     []string
	FormatIssues []string
}

// HasDrift reports whether any missing, extra, modified, or malformed file was detected.
func (r *DriftReport) HasDrift() bool {
	return len(r.Missing) > 0 || len(r.Extra) > 0 || len(r.Modified) > 0 || len(r.FormatIssues) > 0
}

// Format returns a deterministic human-readable summary of all drift issues.
func (r *DriftReport) Format() string {
	var b strings.Builder
	writeList := func(label string, items []string) {
		for _, item := range items {
			fmt.Fprintf(&b, "%s: %s\n", label, item)
		}
	}
	writeList("missing", r.Missing)
	writeList("extra", r.Extra)
	writeList("modified", r.Modified)
	writeList("format", r.FormatIssues)
	return b.String()
}

// Apply writes planned reference files under outDir (or previews them without disk mutations when dryRun is true).
func Apply(outDir string, plan *PlanResult, dryRun bool) (*ApplyReport, error) {
	if strings.TrimSpace(outDir) == "" {
		return nil, fmt.Errorf("docsgen: output directory is required")
	}
	if plan == nil {
		return nil, fmt.Errorf("docsgen: plan is required")
	}

	report := &ApplyReport{DryRun: dryRun}
	expected := make(map[string][]byte, len(plan.Files))
	for _, f := range plan.Files {
		expected[f.RelPath] = f.Content
		absPath := filepath.Join(outDir, filepath.FromSlash(f.RelPath))
		existing, err := os.ReadFile(absPath)
		switch {
		case err == nil:
			if bytes.Equal(existing, f.Content) {
				report.Unchanged = append(report.Unchanged, f.RelPath)
				continue
			}
			report.Updated = append(report.Updated, f.RelPath)
		case errors.Is(err, os.ErrNotExist):
			report.Created = append(report.Created, f.RelPath)
		default:
			return nil, fmt.Errorf("docsgen: read %s: %w", f.RelPath, err)
		}

		if !dryRun {
			if err := writeAtomic(absPath, f.Content); err != nil {
				return nil, fmt.Errorf("docsgen: write %s: %w", f.RelPath, err)
			}
		}
	}

	// Prune stale generated files inside managed reference directories only.
	for _, dirRel := range managedReferenceDirs {
		dirAbs := filepath.Join(outDir, filepath.FromSlash(dirRel))
		if _, err := os.Stat(dirAbs); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("docsgen: stat %s: %w", dirRel, err)
		}

		err := filepath.WalkDir(dirAbs, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			relOS, err := filepath.Rel(outDir, p)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(relOS)
			if _, ok := expected[rel]; ok {
				return nil
			}
			// Only auto-remove files bearing our generated marker so hand-authored pages are never deleted silently.
			raw, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			if !bytes.Contains(raw, []byte(GeneratedMarker)) {
				return nil
			}
			report.Deleted = append(report.Deleted, rel)
			if !dryRun {
				if rmErr := os.Remove(p); rmErr != nil {
					return rmErr
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("docsgen: prune %s: %w", dirRel, err)
		}
	}

	sort.Strings(report.Created)
	sort.Strings(report.Updated)
	sort.Strings(report.Unchanged)
	sort.Strings(report.Deleted)
	return report, nil
}

// Check verifies that outDir matches plan byte-for-byte with UTF-8 (no BOM), LF line endings,
// and no unexpected extra files in managed reference directories.
func Check(outDir string, plan *PlanResult) (*DriftReport, error) {
	if strings.TrimSpace(outDir) == "" {
		return nil, fmt.Errorf("docsgen: output directory is required")
	}
	if plan == nil {
		return nil, fmt.Errorf("docsgen: plan is required")
	}

	report := &DriftReport{}
	expected := make(map[string]struct{}, len(plan.Files))

	for _, f := range plan.Files {
		expected[f.RelPath] = struct{}{}
		absPath := filepath.Join(outDir, filepath.FromSlash(f.RelPath))
		raw, err := os.ReadFile(absPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				report.Missing = append(report.Missing, f.RelPath)
				continue
			}
			return nil, fmt.Errorf("docsgen: read %s: %w", f.RelPath, err)
		}

		formatErr := false
		if bytes.HasPrefix(raw, utf8BOM) {
			report.FormatIssues = append(report.FormatIssues, f.RelPath+" (unexpected UTF-8 BOM)")
			formatErr = true
		}
		if bytes.Contains(raw, []byte("\r")) {
			report.FormatIssues = append(report.FormatIssues, f.RelPath+" (CRLF/CR line endings not allowed)")
			formatErr = true
		}
		if !bytes.Equal(raw, f.Content) && !formatErr {
			report.Modified = append(report.Modified, f.RelPath)
		} else if formatErr && !bytes.Equal(normalizeLFNoBOM(raw), f.Content) {
			report.Modified = append(report.Modified, f.RelPath)
		}
	}

	for _, dirRel := range managedReferenceDirs {
		dirAbs := filepath.Join(outDir, filepath.FromSlash(dirRel))
		if _, err := os.Stat(dirAbs); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("docsgen: stat %s: %w", dirRel, err)
		}

		err := filepath.WalkDir(dirAbs, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			relOS, err := filepath.Rel(outDir, p)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(relOS)
			if _, ok := expected[rel]; !ok {
				report.Extra = append(report.Extra, rel)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("docsgen: walk %s: %w", dirRel, err)
		}
	}

	sort.Strings(report.Missing)
	sort.Strings(report.Extra)
	sort.Strings(report.Modified)
	sort.Strings(report.FormatIssues)
	return report, nil
}

func writeAtomic(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".docsgen-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, target); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(target)
			if err2 := os.Rename(tmpPath, target); err2 != nil {
				return err2
			}
		} else {
			return err
		}
	}
	cleanup = false
	return nil
}

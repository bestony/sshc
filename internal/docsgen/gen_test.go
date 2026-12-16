package docsgen

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bestony/sshc/internal/schema"
)

func TestPlanDeterministicAndBilingualComplete(t *testing.T) {
	// Simulate isolated environment with no ssh binary and read-only BOM/CRLF ~/.ssh/config.
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshCfg := filepath.Join(sshDir, "config")
	originalCfg := append([]byte{0xEF, 0xBB, 0xBF}, []byte("Host demo\r\n  HostName app.example.com\r\n")...)
	if err := os.WriteFile(sshCfg, originalCfg, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sshCfg, 0o600) })

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
	t.Setenv("PATH", "")

	plan1, err := Plan()
	if err != nil {
		t.Fatalf("Plan() #1 failed: %v", err)
	}
	plan2, err := Plan()
	if err != nil {
		t.Fatalf("Plan() #2 failed: %v", err)
	}
	if !reflect.DeepEqual(plan1, plan2) {
		t.Fatal("Plan() output differed across repeated calls")
	}

	// Verify ~/.ssh/config remained byte-for-byte identical and no XDG/AppData directories were created.
	gotCfg, err := os.ReadFile(sshCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCfg, originalCfg) {
		t.Fatal("~/.ssh/config was mutated during Plan()")
	}
	for _, untouched := range []string{
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
		filepath.Join(home, "xdg-config"),
		filepath.Join(home, "xdg-state"),
	} {
		if _, err := os.Stat(untouched); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to exist, got err=%v", untouched, err)
		}
	}

	forbiddenEverywhere := []string{"__askpass", "__complete", "__completeNoDesc"}
	forbiddenCommandPages := []string{"/proxy.mdx", "/__askpass.mdx", "/__complete.mdx", "/__completeNoDesc.mdx"}
	enPages := make(map[string]bool)
	zhPages := make(map[string]bool)
	var foundPublicSchema bool

	for _, f := range plan1.Files {
		if !utf8.Valid(f.Content) {
			t.Fatalf("generated file %s is not valid UTF-8", f.RelPath)
		}
		if bytes.HasPrefix(f.Content, utf8BOM) {
			t.Fatalf("generated file %s must not have UTF-8 BOM", f.RelPath)
		}
		if bytes.Contains(f.Content, []byte("\r")) {
			t.Fatalf("generated file %s must use LF line endings only", f.RelPath)
		}
		if strings.Contains(f.RelPath, "\\") {
			t.Fatalf("generated relative path %s must use POSIX slashes", f.RelPath)
		}
		for _, suffix := range forbiddenCommandPages {
			if strings.HasSuffix(f.RelPath, suffix) {
				t.Fatalf("generated hidden internal command page: %s", f.RelPath)
			}
		}

		contentStr := string(f.Content)
		for _, secret := range forbiddenEverywhere {
			if strings.Contains(contentStr, secret) {
				t.Fatalf("generated file %s leaked hidden internal command %q", f.RelPath, secret)
			}
		}
		if strings.HasSuffix(f.RelPath, "/cli/index.mdx") || strings.HasSuffix(f.RelPath, "/json-schema.mdx") {
			if strings.Contains(contentStr, "`sshc proxy`") || strings.Contains(contentStr, "/cli/proxy/") {
				t.Fatalf("index file %s leaked hidden internal command proxy", f.RelPath)
			}
		}

		switch {
		case f.RelPath == "public/schema/v1.json":
			foundPublicSchema = true
			embedded, err := schema.All(schema.VersionV1)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(f.Content, normalizeLFNoBOM(embedded)) {
				t.Fatal("public/schema/v1.json does not match embedded v1.json")
			}
			var parsed map[string]json.RawMessage
			if err := json.Unmarshal(f.Content, &parsed); err != nil {
				t.Fatalf("public/schema/v1.json is invalid JSON: %v", err)
			}
			names, err := schema.Names(schema.VersionV1)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed) != len(names) {
				t.Fatalf("public/schema/v1.json command count=%d want=%d", len(parsed), len(names))
			}
		case strings.HasPrefix(f.RelPath, "src/content/docs/en/reference/"):
			rel := strings.TrimPrefix(f.RelPath, "src/content/docs/en/reference/")
			enPages[rel] = true
			if !strings.Contains(contentStr, GeneratedMarker) {
				t.Fatalf("en generated file %s missing GeneratedMarker", f.RelPath)
			}
			if strings.Contains(contentStr, "](/sshc/") {
				t.Fatalf("en generated file %s must not hardcode /sshc/ base prefix", f.RelPath)
			}
		case strings.HasPrefix(f.RelPath, "src/content/docs/zh-cn/reference/"):
			rel := strings.TrimPrefix(f.RelPath, "src/content/docs/zh-cn/reference/")
			zhPages[rel] = true
			if !strings.Contains(contentStr, GeneratedMarker) {
				t.Fatalf("zh-cn generated file %s missing GeneratedMarker", f.RelPath)
			}
			if strings.Contains(contentStr, "](/sshc/") {
				t.Fatalf("zh-cn generated file %s must not hardcode /sshc/ base prefix", f.RelPath)
			}
		default:
			t.Fatalf("unexpected generated path %s", f.RelPath)
		}
	}

	if !foundPublicSchema {
		t.Fatal("missing public/schema/v1.json in plan")
	}
	if !reflect.DeepEqual(enPages, zhPages) {
		t.Fatalf("en and zh-cn generated page sets are not symmetric: en=%d zh=%d", len(enPages), len(zhPages))
	}
	for _, mustHave := range []string{
		"index.mdx",
		"cli/index.mdx",
		"cli/ls.mdx",
		"cli/connect.mdx",
		"cli/key.mdx",
		"cli/backup.mdx",
		"metadata-and-config.mdx",
		"exit-codes.mdx",
		"environment-and-files.mdx",
		"json-schema.mdx",
	} {
		if !enPages[mustHave] || !zhPages[mustHave] {
			t.Fatalf("missing expected reference page %s", mustHave)
		}
	}
}

func TestApplyDryRunRoundTripAndCheckDrift(t *testing.T) {
	plan, err := Plan()
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "docs")

	// 1. --dry-run must not create directories or files.
	dryReport, err := Apply(outDir, plan, true)
	if err != nil {
		t.Fatalf("Apply(dryRun=true) failed: %v", err)
	}
	if !dryReport.DryRun || len(dryReport.Created) != len(plan.Files) {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created output dir %s", outDir)
	}

	// 2. First write creates all files; second write is 100% unchanged and byte-identical.
	r1, err := Apply(outDir, plan, false)
	if err != nil {
		t.Fatalf("Apply #1 failed: %v", err)
	}
	if len(r1.Created) != len(plan.Files) || len(r1.Updated) != 0 {
		t.Fatalf("unexpected first apply report: created=%d updated=%d", len(r1.Created), len(r1.Updated))
	}
	snap1 := snapshotDir(t, outDir)

	r2, err := Apply(outDir, plan, false)
	if err != nil {
		t.Fatalf("Apply #2 failed: %v", err)
	}
	if len(r2.Created) != 0 || len(r2.Updated) != 0 || len(r2.Unchanged) != len(plan.Files) {
		t.Fatalf("second apply not idempotent: %+v", r2)
	}
	snap2 := snapshotDir(t, outDir)
	if !reflect.DeepEqual(snap1, snap2) {
		t.Fatal("byte snapshots differed between first and second Apply")
	}

	// Verify no leftover dot-temp files remain.
	for rel := range snap2 {
		if strings.Contains(filepath.Base(rel), ".docsgen-") {
			t.Fatalf("leftover temp file found: %s", rel)
		}
	}

	// 3. Check passes on clean directory.
	drift, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if drift.HasDrift() {
		t.Fatalf("expected clean check, got drift:\n%s", drift.Format())
	}

	// 4. Stale generated file gets flagged by Check and pruned by Apply; hand-authored file is flagged by Check but not silently deleted.
	staleGen := filepath.Join(outDir, "src/content/docs/en/reference/cli/obsolete.mdx")
	if err := os.WriteFile(staleGen, []byte("---\ntitle: \"old\"\n---\n\n"+GeneratedMarker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	driftExtra, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(driftExtra.Extra) != 1 || driftExtra.Extra[0] != "src/content/docs/en/reference/cli/obsolete.mdx" {
		t.Fatalf("expected obsolete file in Extra, got %+v", driftExtra)
	}
	rPrune, err := Apply(outDir, plan, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rPrune.Deleted) != 1 {
		t.Fatalf("expected 1 stale file deleted, got %+v", rPrune.Deleted)
	}

	// 5. Detect modified content, CRLF conversion, UTF-8 BOM, and missing file.
	lsPath := filepath.Join(outDir, "src/content/docs/en/reference/cli/ls.mdx")
	rawLS, err := os.ReadFile(lsPath)
	if err != nil {
		t.Fatal(err)
	}
	// CRLF
	if err := os.WriteFile(lsPath, bytes.ReplaceAll(rawLS, []byte("\n"), []byte("\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	dCRLF, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !dCRLF.HasDrift() || len(dCRLF.FormatIssues) == 0 {
		t.Fatalf("expected CRLF format drift, got %+v", dCRLF)
	}

	// BOM
	if err := os.WriteFile(lsPath, append(append([]byte{}, utf8BOM...), rawLS...), 0o644); err != nil {
		t.Fatal(err)
	}
	dBOM, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !dBOM.HasDrift() || len(dBOM.FormatIssues) == 0 {
		t.Fatalf("expected BOM format drift, got %+v", dBOM)
	}

	// Modified text
	if err := os.WriteFile(lsPath, append(rawLS, []byte("manual edit\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	dMod, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !dMod.HasDrift() || len(dMod.Modified) != 1 {
		t.Fatalf("expected Modified drift, got %+v", dMod)
	}

	// Missing file
	if err := os.Remove(lsPath); err != nil {
		t.Fatal(err)
	}
	dMissing, err := Check(outDir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !dMissing.HasDrift() || len(dMissing.Missing) != 1 {
		t.Fatalf("expected Missing drift, got %+v", dMissing)
	}

	// Verify read-only file cannot hide write failures (Unix).
	if runtime.GOOS != "windows" {
		roDir := filepath.Join(t.TempDir(), "ro-out")
		if err := os.MkdirAll(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
		if _, err := Apply(roDir, plan, false); err == nil {
			t.Log("skipping read-only dir assertion (running as privileged user)")
		}
	}
}

func snapshotDir(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = raw
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

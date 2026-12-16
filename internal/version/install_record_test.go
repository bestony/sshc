package version

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
)

func writePrivateTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	dir := filepath.Dir(path)
	if err := safewrite.EnsurePrivateDir(dir); err != nil {
		t.Fatalf("EnsurePrivateDir(%q): %v", dir, err)
	}
	tmp, err := safewrite.StagePrivate(dir, data)
	if err != nil {
		t.Fatalf("StagePrivate(%q): %v", dir, err)
	}
	_, err = os.Lstat(path)
	if err := safewrite.ReplaceFile(tmp, path, err == nil); err != nil {
		_ = os.Remove(tmp)
		t.Fatalf("ReplaceFile(%q): %v", path, err)
	}
}

func TestResolveInstallRecordPathCrossPlatformAndSSHOverlap(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }

	// Default ignores APPDATA / LOCALAPPDATA and uses ~/.local/state/sshc/install.json.
	got, err := ResolveInstallRecordPath(func(k string) string {
		switch k {
		case "APPDATA":
			return filepath.Join(home, "AppData", "Roaming")
		case "LOCALAPPDATA":
			return filepath.Join(home, "AppData", "Local")
		default:
			return ""
		}
	}, homeFn)
	if err != nil {
		t.Fatalf("ResolveInstallRecordPath default: %v", err)
	}
	wantDefault, err := safewrite.Canonical(filepath.Join(home, ".local", "state", "sshc", "install.json"))
	if err != nil {
		t.Fatalf("Canonical default: %v", err)
	}
	if !safewrite.SamePath(got, wantDefault) {
		t.Fatalf("default path = %q, want %q", got, wantDefault)
	}

	// Absolute XDG_STATE_HOME is honored; relative XDG_STATE_HOME falls back to default.
	xdg := filepath.Join(home, "custom-state")
	gotXDG, err := ResolveInstallRecordPath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return xdg
		}
		return ""
	}, homeFn)
	wantXDG, err2 := safewrite.Canonical(filepath.Join(xdg, "sshc", "install.json"))
	if err != nil || err2 != nil || !safewrite.SamePath(gotXDG, wantXDG) {
		t.Fatalf("XDG path = %q want=%q err=%v/%v", gotXDG, wantXDG, err, err2)
	}

	gotRel, err := ResolveInstallRecordPath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return "relative/state"
		}
		return ""
	}, homeFn)
	if err != nil || !safewrite.SamePath(gotRel, wantDefault) {
		t.Fatalf("relative XDG path = %q want=%q err=%v", gotRel, wantDefault, err)
	}

	// XDG_STATE_HOME overlapping ~/.ssh must be rejected.
	if _, err := ResolveInstallRecordPath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return filepath.Join(home, ".ssh")
		}
		return ""
	}, homeFn); err == nil {
		t.Fatalf("expected error when XDG_STATE_HOME overlaps ~/.ssh")
	}
}

func TestReadInstallRecordBOMCRLFValidationAndTrust(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	recPath := filepath.Join(home, ".local", "state", "sshc", "install.json")
	payload := append([]byte{0xEF, 0xBB, 0xBF}, []byte("{\r\n  \"schema_version\": 1,\r\n  \"installer\": \"install.sh\",\r\n  \"version\": \"1.0.0\",\r\n  \"binary_path\": \"/home/alice/.local/bin/sshc\"\r\n}\r\n")...)
	writePrivateTestFile(t, recPath, payload)

	rec, err := ReadInstallRecord(recPath)
	if err != nil {
		t.Fatalf("ReadInstallRecord BOM+CRLF: %v", err)
	}
	if rec.BinaryPath != "/home/alice/.local/bin/sshc" || rec.Version != "1.0.0" {
		t.Fatalf("unexpected record: %+v", rec)
	}

	// Malformed JSON and missing binary_path fail cleanly.
	badJSON := filepath.Join(home, ".local", "state", "sshc", "bad.json")
	writePrivateTestFile(t, badJSON, []byte("{broken"))
	if _, err := ReadInstallRecord(badJSON); err == nil {
		t.Fatalf("expected error for malformed JSON")
	}
	noBin := filepath.Join(home, ".local", "state", "sshc", "nobin.json")
	writePrivateTestFile(t, noBin, []byte(`{"version":"1.0.0"}`))
	if _, err := ReadInstallRecord(noBin); err == nil {
		t.Fatalf("expected error for missing binary_path")
	}

	// Oversized file rejected.
	big := filepath.Join(home, ".local", "state", "sshc", "big.json")
	writePrivateTestFile(t, big, []byte(`{"binary_path":"`+strings.Repeat("a", maxCacheBytes)+`"}`))
	if _, err := ReadInstallRecord(big); err == nil {
		t.Fatalf("expected error for oversized install.json")
	}

	// Unix overly-broad permissions rejected.
	if runtime.GOOS != "windows" {
		wide := filepath.Join(home, ".local", "state", "sshc", "wide.json")
		writePrivateTestFile(t, wide, []byte(`{"binary_path":"/tmp/sshc"}`))
		if err := os.Chmod(wide, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadInstallRecord(wide); err == nil {
			t.Fatalf("expected trust rejection for 0666 install.json")
		}
	}
}

func TestDetectUpgradeHintInstallScriptAndFallbacks(t *testing.T) {
	t.Parallel()

	relURL := "https://github.com/bestony/sshc/releases/tag/v1.2.0"

	// 1. Linux matching install.json -> Unix one-line upgrade command.
	home := t.TempDir()
	binPath := filepath.Join(home, ".local", "bin", "sshc")
	recPath := filepath.Join(home, ".local", "state", "sshc", "install.json")
	writePrivateTestFile(t, recPath, []byte(`{"schema_version":1,"installer":"install.sh","version":"1.0.0","binary_path":"`+filepath.ToSlash(binPath)+`"}`+"\n"))

	gotLinux := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:        "linux",
		Executable:  binPath,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if gotLinux.Channel != ChannelInstallScript || gotLinux.Command != UnixInstallUpgradeCommand {
		t.Fatalf("linux install.json = %+v, want install-script unix command", gotLinux)
	}

	// 2. macOS matching install.json -> Unix one-line upgrade command.
	gotMac := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:              "darwin",
		Executable:        binPath,
		Getenv:            func(string) string { return "" },
		InstallRecordPath: recPath,
	})
	if gotMac.Channel != ChannelInstallScript || gotMac.Command != UnixInstallUpgradeCommand {
		t.Fatalf("darwin install.json = %+v, want install-script unix command", gotMac)
	}

	// 3. Windows matching install.json (case-insensitive) -> PowerShell one-line upgrade command.
	winHome := t.TempDir()
	winRec := filepath.Join(winHome, ".local", "state", "sshc", "install.json")
	writePrivateTestFile(t, winRec, []byte("{\"schema_version\":1,\"installer\":\"install.ps1\",\"binary_path\":\"C:\\\\Users\\\\Alice\\\\AppData\\\\Local\\\\Programs\\\\sshc\\\\bin\\\\sshc.exe\"}\n"))
	gotWin := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:        "windows",
		Executable:  `c:\users\alice\appdata\local\programs\sshc\bin\sshc.exe`,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return winHome, nil },
	})
	if gotWin.Channel != ChannelInstallScript || gotWin.Command != WindowsInstallUpgradeCommand {
		t.Fatalf("windows install.json = %+v, want install-script windows command", gotWin)
	}

	// 4. Package manager path takes precedence even if install.json exists.
	gotBrew := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:              "darwin",
		Executable:        "/opt/homebrew/bin/sshc",
		ResolvedPath:      "/opt/homebrew/Cellar/sshc/1.0.0/bin/sshc",
		Getenv:            func(string) string { return "" },
		InstallRecordPath: recPath,
	})
	if gotBrew.Channel != ChannelHomebrew || gotBrew.Command != "brew upgrade sshc" {
		t.Fatalf("homebrew precedence broken: %+v", gotBrew)
	}

	// 5. Path mismatch -> falls back to ChannelUnknown + Releases URL.
	gotMismatch := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:        "linux",
		Executable:  filepath.Join(home, "other", "sshc"),
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if gotMismatch.Channel != ChannelUnknown || gotMismatch.Command != "" || gotMismatch.URL != relURL {
		t.Fatalf("mismatch should fallback to unknown: %+v", gotMismatch)
	}

	// 6. Decoy install.json under LOCALAPPDATA / APPDATA must be ignored.
	decoyHome := t.TempDir()
	decoyRec := filepath.Join(decoyHome, "AppData", "Local", "sshc", "install.json")
	writePrivateTestFile(t, decoyRec, []byte(`{"binary_path":"C:\\Tools\\sshc.exe"}`))
	gotDecoy := DetectUpgradeHint(relURL, ChannelDetectOptions{
		GOOS:       "windows",
		Executable: `C:\Tools\sshc.exe`,
		Getenv: func(k string) string {
			if k == "LOCALAPPDATA" {
				return filepath.Join(decoyHome, "AppData", "Local")
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return decoyHome, nil },
	})
	if gotDecoy.Channel != ChannelUnknown || gotDecoy.Command != "" {
		t.Fatalf("LOCALAPPDATA decoy must be ignored: %+v", gotDecoy)
	}
}

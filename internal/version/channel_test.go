package version

import (
	"errors"
	"io/fs"
	"os"
	"testing"
	"time"
)

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func fakeStat(existing ...string) func(string) (os.FileInfo, error) {
	set := make(map[string]bool, len(existing))
	for _, p := range existing {
		set[p] = true
	}
	return func(p string) (os.FileInfo, error) {
		if set[p] {
			return fakeFileInfo{name: p}, nil
		}
		return nil, os.ErrNotExist
	}
}

func fakeLookPath(existing ...string) func(string) (string, error) {
	set := make(map[string]bool, len(existing))
	for _, p := range existing {
		set[p] = true
	}
	return func(name string) (string, error) {
		if set[name] {
			return "/usr/bin/" + name, nil
		}
		return "", errors.New("not found")
	}
}

func TestDetectUpgradeHintAllChannelsAndFallbacks(t *testing.T) {
	t.Parallel()

	relURL := "https://github.com/bestony/sshc/releases/tag/v1.2.0"
	noEnv := func(string) string { return "" }
	noGlob := func(string) ([]string, error) { return nil, nil }

	cases := []struct {
		name        string
		releaseURL  string
		opts        ChannelDetectOptions
		wantChannel InstallChannel
		wantCmd     string
		wantURL     string
	}{
		{
			name:       "macos_homebrew_arm64_opt",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:         "darwin",
				Executable:   "/opt/homebrew/bin/sshc",
				ResolvedPath: "/opt/homebrew/Cellar/sshc/1.0.0/bin/sshc",
				Getenv:       noEnv,
				Stat:         fakeStat(),
				Glob:         noGlob,
				LookPath:     fakeLookPath(),
			},
			wantChannel: ChannelHomebrew,
			wantCmd:     "brew upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "macos_homebrew_intel_cellar_symlink",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:         "darwin",
				Executable:   "/usr/local/bin/sshc",
				ResolvedPath: "/usr/local/Cellar/sshc/1.0.0/bin/sshc",
				Getenv:       noEnv,
				Stat:         fakeStat(),
				Glob:         noGlob,
				LookPath:     fakeLookPath(),
			},
			wantChannel: ChannelHomebrew,
			wantCmd:     "brew upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "macos_manual_usr_local_not_misclassified_as_homebrew",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:         "darwin",
				Executable:   "/usr/local/bin/sshc",
				ResolvedPath: "/usr/local/bin/sshc",
				Getenv: func(k string) string {
					if k == "HOMEBREW_PREFIX" {
						return "/usr/local"
					}
					return ""
				},
				Stat:     fakeStat(),
				Glob:     noGlob,
				LookPath: fakeLookPath(),
			},
			wantChannel: ChannelUnknown,
			wantCmd:     "",
			wantURL:     relURL,
		},
		{
			name:       "linux_linuxbrew",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:         "linux",
				Executable:   "/home/linuxbrew/.linuxbrew/bin/sshc",
				ResolvedPath: "/home/linuxbrew/.linuxbrew/Cellar/sshc/1.0.0/bin/sshc",
				Getenv:       noEnv,
				Stat:         fakeStat(),
				Glob:         noGlob,
				LookPath:     fakeLookPath(),
			},
			wantChannel: ChannelHomebrew,
			wantCmd:     "brew upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "windows_scoop_apps",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "windows",
				Executable: `C:\Users\Alice\scoop\apps\sshc\current\sshc.exe`,
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelScoop,
			wantCmd:     "scoop update sshc",
			wantURL:     relURL,
		},
		{
			name:       "windows_scoop_shims",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "windows",
				Executable: `C:\Users\Alice\scoop\shims\sshc.exe`,
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelScoop,
			wantCmd:     "scoop update sshc",
			wantURL:     relURL,
		},
		{
			name:       "windows_winget_packages",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "windows",
				Executable: `C:\Users\Alice\AppData\Local\Microsoft\WinGet\Packages\bestony.sshc_Microsoft.Winget.Source\sshc.exe`,
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelWinget,
			wantCmd:     "winget upgrade bestony.sshc",
			wantURL:     relURL,
		},
		{
			name:       "windows_winget_links",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "windows",
				Executable: `C:\Users\Alice\AppData\Local\Microsoft\WinGet\Links\sshc.exe`,
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelWinget,
			wantCmd:     "winget upgrade bestony.sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_apt_dpkg_list",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat("/var/lib/dpkg/info/sshc.list"),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelApt,
			wantCmd:     "sudo apt update && sudo apt upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_apt_dpkg_multiarch_glob",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob: func(pattern string) ([]string, error) {
					if pattern == "/var/lib/dpkg/info/sshc:*.list" {
						return []string{"/var/lib/dpkg/info/sshc:amd64.list"}, nil
					}
					return nil, nil
				},
				LookPath: fakeLookPath(),
			},
			wantChannel: ChannelApt,
			wantCmd:     "sudo apt update && sudo apt upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_rpm_dnf",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat("/usr/lib/sysimage/rpm", "/usr/bin/dnf"),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelRPM,
			wantCmd:     "sudo dnf upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_rpm_zypper",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat("/var/lib/rpm", "/usr/bin/zypper"),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelRPM,
			wantCmd:     "sudo zypper update sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_rpm_yum",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat("/var/lib/rpm"),
				Glob:       noGlob,
				LookPath:   fakeLookPath("yum"),
			},
			wantChannel: ChannelRPM,
			wantCmd:     "sudo yum upgrade sshc",
			wantURL:     relURL,
		},
		{
			name:       "linux_manual_usr_local_ignores_dpkg_and_falls_back_to_releases",
			releaseURL: relURL,
			opts: ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/local/bin/sshc",
				Getenv:     noEnv,
				Stat:       fakeStat("/var/lib/dpkg/info/sshc.list"),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelUnknown,
			wantCmd:     "",
			wantURL:     relURL,
		},
		{
			name:       "windows_manual_path_missing_release_url_uses_default_releases_page",
			releaseURL: "",
			opts: ChannelDetectOptions{
				GOOS:       "windows",
				Executable: `C:\Tools\sshc.exe`,
				Getenv:     noEnv,
				Stat:       fakeStat(),
				Glob:       noGlob,
				LookPath:   fakeLookPath(),
			},
			wantChannel: ChannelUnknown,
			wantCmd:     "",
			wantURL:     DefaultReleasesPageURL,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := DetectUpgradeHint(tc.releaseURL, tc.opts)
			if got.Channel != tc.wantChannel || got.Command != tc.wantCmd || got.URL != tc.wantURL {
				t.Fatalf("DetectUpgradeHint() = %+v, want {Channel:%s Command:%q URL:%q}", got, tc.wantChannel, tc.wantCmd, tc.wantURL)
			}
		})
	}
}

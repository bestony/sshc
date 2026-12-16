package sshconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatchIncludePatternUnixAndWindows(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		cand     string
		targetOS string
		want     bool
		wantErr  bool
	}{
		{
			name:     "unix literal exact",
			pattern:  "/home/dev/.ssh/config.d/work",
			cand:     "/home/dev/.ssh/config.d/work",
			targetOS: "linux",
			want:     true,
		},
		{
			name:     "unix literal case sensitive",
			pattern:  "/home/dev/.ssh/config.d/work",
			cand:     "/home/dev/.ssh/config.d/Work",
			targetOS: "linux",
			want:     false,
		},
		{
			name:     "unix glob star matches regular file",
			pattern:  "/home/dev/.ssh/config.d/*",
			cand:     "/home/dev/.ssh/config.d/work",
			targetOS: "linux",
			want:     true,
		},
		{
			name:     "unix glob star rejects dotfile",
			pattern:  "/home/dev/.ssh/config.d/*",
			cand:     "/home/dev/.ssh/config.d/.work",
			targetOS: "linux",
			want:     false,
		},
		{
			name:     "unix explicit dot glob allows dotfile",
			pattern:  "/home/dev/.ssh/config.d/.*",
			cand:     "/home/dev/.ssh/config.d/.work",
			targetOS: "linux",
			want:     true,
		},
		{
			name:     "unix glob star does not cross subdirectory",
			pattern:  "/home/dev/.ssh/config.d/*",
			cand:     "/home/dev/.ssh/config.d/team/work",
			targetOS: "linux",
			want:     false,
		},
		{
			name:     "unix multi-segment glob matches nested file",
			pattern:  "/home/dev/.ssh/config.d/*/*.conf",
			cand:     "/home/dev/.ssh/config.d/team/work.conf",
			targetOS: "darwin",
			want:     true,
		},
		{
			name:     "unix multi-segment glob rejects hidden dir",
			pattern:  "/home/dev/.ssh/config.d/*/*.conf",
			cand:     "/home/dev/.ssh/config.d/.hidden/work.conf",
			targetOS: "darwin",
			want:     false,
		},
		{
			name:     "windows slash and case insensitive glob",
			pattern:  `C:\Users\Alice\.ssh\config.d\*.conf`,
			cand:     `c:/users/alice/.ssh/config.d/Work.CONF`,
			targetOS: "windows",
			want:     true,
		},
		{
			name:     "windows glob rejects dotfile",
			pattern:  `C:\Users\Alice\.ssh\config.d\*`,
			cand:     `C:\Users\Alice\.ssh\config.d\.secret`,
			targetOS: "windows",
			want:     false,
		},
		{
			name:     "windows different drives do not match",
			pattern:  `C:\Users\Alice\.ssh\config.d\*`,
			cand:     `D:\Users\Alice\.ssh\config.d\work`,
			targetOS: "windows",
			want:     false,
		},
		{
			name:     "windows UNC path matches",
			pattern:  `\\Server\Share\ssh\config.d\*`,
			cand:     `//server/share/ssh/config.d/work`,
			targetOS: "windows",
			want:     true,
		},
		{
			name:     "invalid glob syntax returns error",
			pattern:  "/home/dev/.ssh/config.d/[unclosed",
			cand:     "/home/dev/.ssh/config.d/work",
			targetOS: "linux",
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MatchIncludePattern(tc.pattern, tc.cand, tc.targetOS)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (matched=%v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("MatchIncludePattern(%q, %q, %q) = %v, want %v", tc.pattern, tc.cand, tc.targetOS, got, tc.want)
			}
		})
	}
}

func TestStaticIncludePrefixAndCanonicalMatch(t *testing.T) {
	prefix, rest := StaticIncludePrefix("/home/dev/.ssh/config.d/*/*.conf", "linux")
	if prefix != "/home/dev/.ssh/config.d" || rest != "*/*.conf" {
		t.Fatalf("StaticIncludePrefix unix = (%q, %q)", prefix, rest)
	}
	wPrefix, wRest := StaticIncludePrefix(`C:\Users\Dev\.ssh\config.d\*.conf`, "windows")
	if wPrefix != `C:\Users\Dev\.ssh\config.d` || wRest != `*.conf` {
		t.Fatalf("StaticIncludePrefix windows = (%q, %q)", wPrefix, wRest)
	}
	litPrefix, litRest := StaticIncludePrefix("/home/dev/.ssh/config.d/work", "linux")
	if litPrefix != "/home/dev/.ssh/config.d/work" || litRest != "" {
		t.Fatalf("StaticIncludePrefix literal = (%q, %q)", litPrefix, litRest)
	}

	// Symlinked Include directory: pattern via symlink should match canonical path and vice versa,
	// while still rejecting dot-prefixed files.
	base := t.TempDir()
	realDir := filepath.Join(base, "real.d")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "config.d")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	resolve := func(p string) (string, error) {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Abs(r)
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil {
			return "", err
		}
		absParent, err := filepath.Abs(parent)
		if err != nil {
			return "", err
		}
		return filepath.Join(absParent, filepath.Base(p)), nil
	}

	pat := filepath.Join(linkDir, "*")
	ok, err := MatchIncludePatternCanonical(pat, filepath.Join(realDir, "work"), "", resolve)
	if err != nil || !ok {
		t.Fatalf("expected symlink-canonicalized match, got ok=%v err=%v", ok, err)
	}
	ok, err = MatchIncludePatternCanonical(pat, filepath.Join(realDir, ".hidden"), "", resolve)
	if err != nil || ok {
		t.Fatalf("expected dotfile rejected even via canonical match, got ok=%v err=%v", ok, err)
	}
}

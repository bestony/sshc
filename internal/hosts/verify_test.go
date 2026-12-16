package hosts

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestVerifyPostWriteBranches(t *testing.T) {
	t.Parallel()

	t.Run("disabled_skips_silently_with_zero_calls", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Host web\n    HostName 10.0.0.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
			Disabled: true,
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, nil
			},
		})
		if err != nil || len(warns) != 0 || calls != 0 {
			t.Fatalf("disabled: warns=%+v err=%v calls=%d", warns, err, calls)
		}
	})

	t.Run("missing_root_config_skips_silently", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "missing-config")
		calls := 0
		warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, nil
			},
		})
		if err != nil || len(warns) != 0 || calls != 0 {
			t.Fatalf("missing root: warns=%+v err=%v calls=%d", warns, err, calls)
		}
	})

	t.Run("normal_write_invokes_ssh_once_with_fixed_probe_host", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Host web\n    HostName 10.0.0.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var (
			calls   int
			gotBin  string
			gotArgs []string
			hasDL   bool
		)
		warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
			SSHBinary: "custom-ssh",
			RunSSH: func(ctx context.Context, bin string, args []string) ([]byte, error) {
				calls++
				gotBin = bin
				gotArgs = append([]string(nil), args...)
				_, hasDL = ctx.Deadline()
				return nil, nil
			},
		})
		if err != nil || len(warns) != 0 {
			t.Fatalf("normal verify: warns=%+v err=%v", warns, err)
		}
		if calls != 1 || gotBin != "custom-ssh" || !hasDL {
			t.Fatalf("calls=%d bin=%q hasDeadline=%v", calls, gotBin, hasDL)
		}
		wantArgs := []string{"-F", cfg, "-G", VerifyProbeHost}
		if !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
		}
	})

	t.Run("non_zero_exit_returns_config_rejected_with_stderr_and_line", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Host web\n    Port abc\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name     string
			stderr   string
			runErr   error
			wantLine int
			wantOut  string
		}{
			{
				name:     "openssh_space_line_colon_crlf",
				stderr:   cfg + " line 2: Bad port 'abc'.\r\n" + cfg + ": terminating, 1 bad configuration options\r\n",
				runErr:   errors.New("exit status 255"),
				wantLine: 2,
				wantOut:  cfg + " line 2: Bad port 'abc'.\n" + cfg + ": terminating, 1 bad configuration options",
			},
			{
				name:     "openssh_colon_line_colon",
				stderr:   cfg + ": line 14: Bad configuration option: bogusopt\n",
				runErr:   errors.New("exit status 255"),
				wantLine: 14,
				wantOut:  cfg + ": line 14: Bad configuration option: bogusopt",
			},
			{
				name:     "empty_stderr_falls_back_to_err",
				stderr:   "   \n",
				runErr:   errors.New("exit status 255"),
				wantLine: 0,
				wantOut:  "exit status 255",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
					RunSSH: func(context.Context, string, []string) ([]byte, error) {
						return []byte(tc.stderr), tc.runErr
					},
				})
				if len(warns) != 0 {
					t.Fatalf("unexpected warnings: %+v", warns)
				}
				var rejected *ConfigRejectedError
				if !errors.As(err, &rejected) {
					t.Fatalf("err = %T (%v), want *ConfigRejectedError", err, err)
				}
				if rejected.Line != tc.wantLine || rejected.SSHOutput != tc.wantOut || rejected.RootConfig != cfg {
					t.Fatalf("rejected = %+v, want line=%d out=%q root=%q", rejected, tc.wantLine, tc.wantOut, cfg)
				}
			})
		}
	})

	t.Run("match_exec_in_root_or_include_skips_without_spawning_ssh", func(t *testing.T) {
		cases := []struct {
			name  string
			files map[string]string
		}{
			{
				name: "root_match_exec",
				files: map[string]string{
					"config": "Match exec \"touch /tmp/pwn\"\n    User alice\n",
				},
			},
			{
				name: "included_child_match_exec",
				files: map[string]string{
					"config":        "Include conf.d/*\nHost web\n    HostName 10.0.0.1\n",
					"conf.d/01.cfg": "Match host prod exec \"id\"\n    User ops\n",
				},
			},
			{
				name: "ambiguous_quoted_match_with_exec",
				files: map[string]string{
					"config": "Match host=\"prod\" !Exec=\"false\"\n    User ops\n",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				home := t.TempDir()
				sshDir := filepath.Join(home, ".ssh")
				for rel, content := range tc.files {
					full := filepath.Join(sshDir, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(full, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				cfg := filepath.Join(sshDir, "config")
				calls := 0
				warns, err := verifyPostWrite(context.Background(), cfg, []sc.LoadOption{sc.WithHomeDir(home)}, VerifyOptions{
					AllowExec: false,
					RunSSH: func(context.Context, string, []string) ([]byte, error) {
						calls++
						return nil, nil
					},
				})
				if err != nil || calls != 0 {
					t.Fatalf("match_exec should not spawn ssh: err=%v calls=%d", err, calls)
				}
				if len(warns) != 1 || warns[0].Code != "verify_skipped" || warns[0].Reason != VerifySkipMatchExec {
					t.Fatalf("warns = %+v, want verify_skipped/match_exec", warns)
				}

				// When AllowExec=true, ssh IS invoked once.
				warns2, err2 := verifyPostWrite(context.Background(), cfg, []sc.LoadOption{sc.WithHomeDir(home)}, VerifyOptions{
					AllowExec: true,
					RunSSH: func(context.Context, string, []string) ([]byte, error) {
						calls++
						return nil, nil
					},
				})
				if err2 != nil || len(warns2) != 0 || calls != 1 {
					t.Fatalf("allow_exec=true: warns=%+v err=%v calls=%d", warns2, err2, calls)
				}
			})
		}
	})

	t.Run("non_exec_match_block_still_verifies", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Match host \"*.example.com\"\n    User deploy\n"), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, nil
			},
		})
		if err != nil || len(warns) != 0 || calls != 1 {
			t.Fatalf("non-exec Match should verify: warns=%+v err=%v calls=%d", warns, err, calls)
		}
	})

	t.Run("ssh_lookup_failures_emit_verify_skipped", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Host web\n    HostName 10.0.0.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		subdir := filepath.Join(dir, "ssh-dir")
		if err := os.Mkdir(subdir, 0700); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name string
			opts VerifyOptions
		}{
			{
				name: "not_found",
				opts: VerifyOptions{
					LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
				},
			},
			{
				name: "err_dot_rejected",
				opts: VerifyOptions{
					LookPath: func(string) (string, error) { return "./ssh", exec.ErrDot },
				},
			},
			{
				name: "directory_rejected",
				opts: VerifyOptions{
					LookPath: func(string) (string, error) { return subdir, nil },
				},
			},
			{
				name: "tilde_expansion_missing_binary",
				opts: VerifyOptions{
					SSHBinary:   "~/bin/missing-ssh",
					UserHomeDir: func() (string, error) { return dir, nil },
					LookPath: func(p string) (string, error) {
						want := filepath.Join(dir, "bin", "missing-ssh")
						if p != want {
							return "", errors.New("unexpected expanded path: " + p)
						}
						return "", exec.ErrNotFound
					},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				calls := 0
				tc.opts.RunSSH = func(context.Context, string, []string) ([]byte, error) {
					calls++
					return nil, nil
				}
				warns, err := verifyPostWrite(context.Background(), cfg, nil, tc.opts)
				if err != nil || calls != 0 {
					t.Fatalf("expected skip without run: err=%v calls=%d", err, calls)
				}
				if len(warns) != 1 || warns[0].Code != "verify_skipped" || warns[0].Reason != VerifySkipSSHNotFound {
					t.Fatalf("warns = %+v, want verify_skipped/ssh_not_found", warns)
				}
			})
		}
	})

	t.Run("timeout_skips_without_error_and_emits_verify_skipped", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		if err := os.WriteFile(cfg, []byte("Host web\n    HostName 10.0.0.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		warns, err := verifyPostWrite(context.Background(), cfg, nil, VerifyOptions{
			Timeout: 30 * time.Millisecond,
			RunSSH: func(ctx context.Context, _ string, _ []string) ([]byte, error) {
				<-ctx.Done()
				return nil, errors.New("signal: killed")
			},
		})
		if err != nil {
			t.Fatalf("timeout should not return error, got %v", err)
		}
		if len(warns) != 1 || warns[0].Code != "verify_skipped" || warns[0].Reason != VerifySkipTimeout {
			t.Fatalf("warns = %+v, want verify_skipped/timeout", warns)
		}
	})
}

func TestVerifyPostWriteRealOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skipf("ssh not installed: %v", err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("Host web\n    HostName 10.0.0.1\n    Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}
	warns, err := verifyPostWrite(context.Background(), good, nil, VerifyOptions{})
	if err != nil || len(warns) != 0 {
		t.Fatalf("real ssh rejected valid config: warns=%+v err=%v", warns, err)
	}

	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("Host web\n    Port abc\n"), 0600); err != nil {
		t.Fatal(err)
	}
	warns, err = verifyPostWrite(context.Background(), bad, nil, VerifyOptions{})
	var rejected *ConfigRejectedError
	if len(warns) != 0 || !errors.As(err, &rejected) {
		t.Fatalf("real ssh did not reject invalid port: warns=%+v err=%v", warns, err)
	}
	if rejected.Line != 2 || !strings.Contains(strings.ToLower(rejected.SSHOutput), "port") {
		t.Fatalf("unexpected rejected details: %+v", rejected)
	}
}

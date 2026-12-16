package hosts

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func setupImportTestEnv(t *testing.T) (home, stateDir, sshDir string) {
	t.Helper()
	home = t.TempDir()
	stateDir = filepath.Join(home, "state")
	sshDir = filepath.Join(home, ".ssh")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)
	return home, stateDir, sshDir
}

func assertHostErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", wantCode)
	}
	var he *Error
	if !errors.As(err, &he) || he.Code != wantCode {
		t.Fatalf("error = %v, want code %q", err, wantCode)
	}
}

func TestParseImportJSONFormatsAndValidation(t *testing.T) {
	validHost := `{
		"alias": "web-1",
		"patterns": ["web-1"],
		"hostname": "10.0.1.11",
		"user": "deploy",
		"port": 2222,
		"source": {"file": "/tmp/config", "line": 2, "include_chain": []},
		"meta": {
			"tags": ["Prod", "web"],
			"group": "Work Team",
			"desc": "Main \"web\" node",
			"auth": "password",
			"knock": {"store": "config", "sequence": ["TCP:7000", "udp:8000"]},
			"knock_delay": "200ms",
			"tunnels": [
				{"name": "db", "type": "L", "spec": "5432:localhost:5432"},
				{"name": "socks", "type": "D", "spec": "1080"}
			],
			"extra": {"x-owner": "ops", "a.team": "core"},
			"line": 1
		},
		"options": [
			{"key": "hostname", "value": "10.0.1.11", "line": 3, "known": true},
			{"key": "User", "value": "deploy", "line": 4, "known": true},
			{"key": "Port", "value": "2222", "line": 5, "known": true},
			{"key": "IdentityFile", "value": "~/.ssh/id_a", "line": 6, "known": true},
			{"key": "IdentityFile", "value": "~/.ssh/id_b", "line": 7, "known": true},
			{"key": "UseKeychain", "value": "yes", "line": 8, "known": false}
		],
		"password": "example",
		"future_field": true
	}`

	// 1. Export envelope, ls --json envelope, bare array, UTF-8 BOM, empty array/envelope.
	exportEnv := `{"schema":"sshc/v1","command":"export","ok":true,"data":{"hosts":[` + validHost + `]},"warnings":[]}`
	lsEnv := `{"schema":"sshc/v1","command":"ls","ok":true,"data":{"hosts":[` + validHost + `],"hidden_pattern_blocks":1,"patterns":[["*"]]},"warnings":[]}`
	bareArr := `[` + validHost + `]`
	bomBare := append([]byte{0xEF, 0xBB, 0xBF}, []byte(bareArr)...)

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"export_envelope", []byte(exportEnv)},
		{"ls_envelope", []byte(lsEnv)},
		{"bare_array", []byte(bareArr)},
		{"bom_bare_array", bomBare},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseImportJSON(tc.raw)
			if err != nil {
				t.Fatalf("ParseImportJSON(%s): %v", tc.name, err)
			}
			if len(parsed) != 1 || parsed[0].Alias != "web-1" || !parsed[0].HadPlaintextPassword {
				t.Fatalf("parsed mismatch: %+v", parsed)
			}
			validated, err := validateAllImportHosts(parsed)
			if err != nil {
				t.Fatalf("validateAllImportHosts(%s): %v", tc.name, err)
			}
			if len(validated) != 1 || !validated[0].passwordStripped {
				t.Fatalf("validated mismatch: %+v", validated)
			}
			if strings.Contains(validated[0].metaLine, "auth=password") || strings.Contains(validated[0].metaLine, "do-not-import") {
				t.Fatalf("metaLine leaked password/auth: %q", validated[0].metaLine)
			}
			if validated[0].options[0].Key != "HostName" || len(validated[0].options) != 6 {
				t.Fatalf("unexpected validated options: %+v", validated[0].options)
			}
		})
	}

	// Empty lists are valid.
	for _, raw := range []string{`[]`, `{"schema":"sshc/v1","command":"export","ok":true,"data":{"hosts":[]},"warnings":[]}`} {
		parsed, err := ParseImportJSON([]byte(raw))
		if err != nil || len(parsed) != 0 {
			t.Fatalf("empty input %s: len=%d err=%v", raw, len(parsed), err)
		}
	}

	// Minimal top-level host without options synthesizes HostName, User, Port.
	minParsed, err := ParseImportJSON([]byte(`[{"alias":"mini","hostname":"10.0.0.5","user":"admin","port":2200}]`))
	if err != nil {
		t.Fatalf("minimal host parse: %v", err)
	}
	minValid, err := validateAllImportHosts(minParsed)
	if err != nil {
		t.Fatalf("minimal host validate: %v", err)
	}
	wantOpts := []Setting{
		{Key: "HostName", Value: "10.0.0.5"},
		{Key: "User", Value: "admin"},
		{Key: "Port", Value: "2200"},
	}
	if !reflect.DeepEqual(minValid[0].options, wantOpts) {
		t.Fatalf("synthesized opts = %+v, want %+v", minValid[0].options, wantOpts)
	}

	// Negative cases: every single one MUST fail with invalid_value.
	badInputs := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"whitespace", `   `},
		{"bad_json", `{not json`},
		{"trailing_garbage", `[] []`},
		{"primitive", `"hello"`},
		{"plain_object_no_schema", `{"hosts":[]}`},
		{"wrong_schema", `{"schema":"sshc/v2","ok":true,"data":{"hosts":[]}}`},
		{"envelope_ok_false", `{"schema":"sshc/v1","ok":false,"data":null,"error":{"code":"x","message":"y"}}`},
		{"envelope_null_data", `{"schema":"sshc/v1","ok":true,"data":null}`},
		{"envelope_missing_hosts", `{"schema":"sshc/v1","ok":true,"data":{}}`},
		{"envelope_hosts_not_array", `{"schema":"sshc/v1","ok":true,"data":{"hosts":{}}}`},
		{"host_not_object", `[null]`},
		{"missing_alias", `[{"hostname":"10.0.0.1"}]`},
		{"non_string_alias", `[{"alias":123}]`},
		{"empty_alias", `[{"alias":""}]`},
		{"dash_alias", `[{"alias":"-bad"}]`},
		{"wildcard_alias", `[{"alias":"web-*"}]`},
		{"negated_alias", `[{"alias":"!bad"}]`},
		{"space_alias", `[{"alias":"web 1"}]`},
		{"ctrl_alias", "[{\"alias\":\"web\\n1\"}]"},
		{"duplicate_alias", `[{"alias":"dup"},{"alias":"dup"}]`},
		{"port_zero", `[{"alias":"a","port":0}]`},
		{"port_overflow", `[{"alias":"a","port":70000}]`},
		{"port_float", `[{"alias":"a","port":22.5}]`},
		{"port_string", `[{"alias":"a","port":"22"}]`},
		{"option_control_host", `[{"alias":"a","options":[{"key":"Host","value":"evil"}]}]`},
		{"option_control_match", `[{"alias":"a","options":[{"key":"Match","value":"exec \"id\""}]}]`},
		{"option_control_include", `[{"alias":"a","options":[{"key":"Include","value":"other"}]}]`},
		{"option_control_ignore", `[{"alias":"a","options":[{"key":"IgnoreUnknown","value":"Foo"}]}]`},
		{"option_inline_comment", `[{"alias":"a","options":[{"key":"HostName","value":"10.0.0.1 # evil"}]}]`},
		{"option_newline_inject", "[{\"alias\":\"a\",\"options\":[{\"key\":\"HostName\",\"value\":\"10.0.0.1\\nHost evil\"}]}]"},
		{"option_bad_port", `[{"alias":"a","options":[{"key":"Port","value":"abc"}]}]`},
		{"option_port_out_of_range", `[{"alias":"a","options":[{"key":"Port","value":"65536"}]}]`},
		{"option_empty_key", `[{"alias":"a","options":[{"key":"","value":"1"}]}]`},
		{"option_empty_val", `[{"alias":"a","options":[{"key":"User","value":"   "}]}]`},
		{"hostname_conflict", `[{"alias":"a","hostname":"10.0.0.2","options":[{"key":"HostName","value":"10.0.0.1"}]}]`},
		{"user_conflict", `[{"alias":"a","user":"bob","options":[{"key":"User","value":"alice"}]}]`},
		{"port_conflict", `[{"alias":"a","port":2200,"options":[{"key":"Port","value":"2222"}]}]`},
		{"tag_empty", `[{"alias":"a","meta":{"tags":[""]}}]`},
		{"tag_comma", `[{"alias":"a","meta":{"tags":["a,b"]}}]`},
		{"tag_ctrl", "[{\"alias\":\"a\",\"meta\":{\"tags\":[\"a\\nb\"]}}]"},
		{"group_blank", `[{"alias":"a","meta":{"group":"   "}}]`},
		{"desc_blank", `[{"alias":"a","meta":{"desc":"  "}}]`},
		{"auth_blank", `[{"alias":"a","meta":{"auth":""}}]`},
		{"knock_bad_store", `[{"alias":"a","meta":{"knock":{"store":"file","sequence":["tcp:7000"]}}}]`},
		{"knock_empty_config", `[{"alias":"a","meta":{"knock":{"store":"config","sequence":[]}}}]`},
		{"knock_keyring_with_seq", `[{"alias":"a","meta":{"knock":{"store":"keyring","sequence":["tcp:7000"]}}}]`},
		{"knock_bad_step", `[{"alias":"a","meta":{"knock":{"store":"config","sequence":["icmp:7000"]}}}]`},
		{"knock_delay_zero", `[{"alias":"a","meta":{"knock_delay":"0s"}}]`},
		{"knock_delay_bad", `[{"alias":"a","meta":{"knock_delay":"notaduration"}}]`},
		{"tunnel_bad_name", `[{"alias":"a","meta":{"tunnels":[{"name":"a.b","type":"D","spec":"1080"}]}}]`},
		{"tunnel_bad_type", `[{"alias":"a","meta":{"tunnels":[{"name":"db","type":"X","spec":"5432:localhost:5432"}]}}]`},
		{"tunnel_bad_spec", `[{"alias":"a","meta":{"tunnels":[{"name":"db","type":"L","spec":"0:localhost:5432"}]}}]`},
		{"tunnel_duplicate", `[{"alias":"a","meta":{"tunnels":[{"name":"db","type":"D","spec":"1080"},{"name":"db","type":"D","spec":"1081"}]}}]`},
		{"extra_reserved_key", `[{"alias":"a","meta":{"extra":{"tags":"prod"}}}]`},
		{"extra_reserved_tunnel", `[{"alias":"a","meta":{"extra":{"tunnel.db":"D:1080"}}}]`},
		{"extra_bad_key", `[{"alias":"a","meta":{"extra":{"1bad":"v"}}}]`},
		{"extra_ctrl_val", "[{\"alias\":\"a\",\"meta\":{\"extra\":{\"x-a\":\"bad\\nval\"}}}]"},
	}

	for _, tc := range badInputs {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			parsed, err := ParseImportJSON([]byte(tc.raw))
			if err == nil {
				_, err = validateAllImportHosts(parsed)
			}
			assertHostErrorCode(t, err, "invalid_value")
		})
	}
}

func TestPlanAndCommitImportRoundTripSkipAndOverwrite(t *testing.T) {
	home, stateDir, sshDir := setupImportTestEnv(t)

	// Build a rich source configuration tree and export its HostRecords.
	srcDir := filepath.Join(t.TempDir(), ".ssh")
	if err := os.MkdirAll(filepath.Join(srcDir, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	srcRoot := filepath.Join(srcDir, "config")
	srcSub := filepath.Join(srcDir, "conf.d", "db")
	if err := os.WriteFile(srcRoot, []byte(strings.Join([]string{
		"Include conf.d/*",
		`# sshc: tags=Prod,web group="Work Team" desc="Web front" knock=tcp:7000,udp:8000 knock-delay=200ms tunnel.web=R:8080:localhost:3000 tunnel.socks=D:1080 x-owner=ops`,
		"Host web-1",
		"    HostName 10.0.1.11",
		"    User deploy",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_a",
		"    IdentityFile ~/.ssh/id_b",
		"    UseKeychain yes",
		"    ProxyCommand sshc proxy %n %h %p",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcSub, []byte(strings.Join([]string{
		"# sshc: tags=db group=core knock=keyring tunnel.pg=L:5432:localhost:5432",
		"Host db-1",
		"    HostName db.internal",
		"    User postgres",
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}

	srcTree, err := sc.LoadFile(srcRoot, sc.WithHomeDir(filepath.Dir(srcDir)))
	if err != nil {
		t.Fatal(err)
	}
	origRecords := Index(srcTree).FilteredHostRecords(Context(), Filter{})
	if len(origRecords) != 2 {
		t.Fatalf("expected 2 source records, got %d", len(origRecords))
	}
	exportPayload, err := json.Marshal(map[string]any{
		"schema":   "sshc/v1",
		"command":  "export",
		"ok":       true,
		"data":     map[string]any{"hosts": origRecords},
		"warnings": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Import into empty HOME (~/.ssh/config does not exist yet).
	emptyTree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Index(emptyTree).PlanImport(ImportRequest{
		RawJSON: exportPayload,
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("PlanImport empty home: %v", err)
	}
	if !plan.Changed || !slices.Equal(plan.Added, []string{"db-1", "web-1"}) || len(plan.Skipped) != 0 || len(plan.Files) != 1 {
		t.Fatalf("unexpected plan: added=%v skipped=%v files=%d", plan.Added, plan.Skipped, len(plan.Files))
	}
	if err := plan.Capture(); err != nil {
		t.Fatalf("Capture: %v", err)
	}
	plan.Verify = VerifyOptions{Disabled: true}
	res, err := plan.Commit()
	if err != nil || !res.Changed || len(res.Backups) != 1 {
		t.Fatalf("Commit: res=%+v err=%v", res, err)
	}
	wantStateDir, err := safewrite.Canonical(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantStateDir, res.Backups[0]) {
		t.Fatalf("backup %q not under stateDir %q", res.Backups[0], wantStateDir)
	}

	// Re-export from newly created config and compare field-for-field.
	afterTree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	gotRecords := Index(afterTree).FilteredHostRecords(Context(), Filter{})
	if len(gotRecords) != len(origRecords) {
		t.Fatalf("round-trip count=%d want=%d", len(gotRecords), len(origRecords))
	}
	for i := range origRecords {
		want := origRecords[i]
		got := gotRecords[i]
		want.Source = HostSource{}
		got.Source = HostSource{}
		want.Meta.Line = nil
		got.Meta.Line = nil
		for j := range want.Options {
			want.Options[j].Line = 0
		}
		for j := range got.Options {
			got.Options[j].Line = 0
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round-trip host[%d] mismatch:\ngot:  %#v\nwant: %#v", i, got, want)
		}
	}

	// 2. Import the exact same payload a second time -> all skipped, changed: false, zero new backups.
	cfgPath := filepath.Join(sshDir, "config")
	beforeBytes, _ := os.ReadFile(cfgPath)
	plan2, err := Index(afterTree).PlanImport(ImportRequest{
		RawJSON: exportPayload,
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("second PlanImport: %v", err)
	}
	if plan2.Changed || len(plan2.Added) != 0 || !slices.Equal(plan2.Skipped, []string{"db-1", "web-1"}) || len(plan2.Files) != 0 {
		t.Fatalf("second import should skip all: %+v", plan2)
	}
	res2, err := plan2.Commit()
	if err != nil || res2.Changed || len(res2.Backups) != 0 {
		t.Fatalf("second Commit should be no-op: res=%+v err=%v", res2, err)
	}
	afterBytes, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("second import modified config bytes")
	}

	// 3. Byte-identical --overwrite -> changed: false, no backup written.
	plan3, err := Index(afterTree).PlanImport(ImportRequest{
		RawJSON:   exportPayload,
		Overwrite: true,
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("identical overwrite PlanImport: %v", err)
	}
	if plan3.Changed || len(plan3.Overwritten) != 0 || len(plan3.Files) != 0 {
		t.Fatalf("identical overwrite should be unchanged: %+v", plan3)
	}

	// 4. Single undo removes the newly created ~/.ssh/config cleanly.
	undoPlan, err := Index(afterTree).UndoPlan()
	if err != nil {
		t.Fatalf("UndoPlan: %v", err)
	}
	undoPlan.Verify = VerifyOptions{Disabled: true}
	if err := undoPlan.Capture(); err != nil {
		t.Fatalf("Undo Capture: %v", err)
	}
	if _, err := undoPlan.Commit(); err != nil {
		t.Fatalf("Undo Commit: %v", err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected undo to delete newly created config, stat err=%v", err)
	}
}

func TestImportMultiFileOverwriteRollbackAndSingleUndo(t *testing.T) {
	home, _, sshDir := setupImportTestEnv(t)
	confD := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}

	rootPath := filepath.Join(sshDir, "config")
	subPath := filepath.Join(confD, "work")
	newPath := filepath.Join(confD, "extra")

	origRoot := "\xef\xbb\xbfInclude conf.d/*\r\n# root comment for web-1\r\n# sshc: tags=old\r\nHost web-1\r\n    HostName 10.0.0.1\r\nHost *\r\n    ServerAliveInterval 60\r\n"
	origSub := "# sub comment for db-1\n# sshc: tags=old-db\nHost db-1\n    HostName 10.0.0.2\nHost keep-1\n    HostName 10.0.0.9\n"
	if err := os.WriteFile(rootPath, []byte(origRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subPath, []byte(origSub), 0o600); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`[
		{"alias":"web-1","hostname":"10.1.0.1","meta":{"tags":["prod"],"auth":"password"}},
		{"alias":"db-1","hostname":"10.1.0.2","meta":{"tags":["db"],"group":"core"}},
		{"alias":"new-1","hostname":"10.1.0.3","meta":{"tags":["fresh"]}}
	]`)

	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate failure on the 2nd file replacement -> automatic rollback of 1st file.
	failPlan, err := Index(tree).PlanImport(ImportRequest{
		RawJSON:       payload,
		TargetFile:    newPath,
		TargetFileSet: true,
		Overwrite:     true,
		HomeDir:       home,
	})
	if err != nil {
		t.Fatalf("PlanImport multi-file: %v", err)
	}
	if len(failPlan.Files) != 3 || !slices.Equal(failPlan.Overwritten, []string{"web-1", "db-1"}) || !slices.Equal(failPlan.Added, []string{"new-1"}) {
		t.Fatalf("unexpected multi-file plan: files=%d ow=%v add=%v", len(failPlan.Files), failPlan.Overwritten, failPlan.Added)
	}
	if len(failPlan.Warnings) != 1 || failPlan.Warnings[0].Code != "password_not_imported" || failPlan.Warnings[0].Alias != "web-1" {
		t.Fatalf("expected password_not_imported warning for web-1, got %+v", failPlan.Warnings)
	}
	if err := failPlan.Capture(); err != nil {
		t.Fatalf("Capture: %v", err)
	}

	origReplace := replaceFileFn
	calls := 0
	replaceFileFn = func(tempPath, destPath string, existed bool) error {
		calls++
		if calls == 2 {
			return errors.New("injected step-2 I/O error")
		}
		return origReplace(tempPath, destPath, existed)
	}
	_, err = failPlan.Commit()
	replaceFileFn = origReplace
	assertHostErrorCode(t, err, "write_failed")

	// Verify all three files are completely rolled back to pre-import bytes/state.
	if got, _ := os.ReadFile(rootPath); string(got) != origRoot {
		t.Fatalf("rootPath not rolled back:\ngot:  %q\nwant: %q", string(got), origRoot)
	}
	if got, _ := os.ReadFile(subPath); string(got) != origSub {
		t.Fatalf("subPath not rolled back:\ngot:  %q\nwant: %q", string(got), origSub)
	}
	if _, statErr := os.Stat(newPath); !os.IsNotExist(statErr) {
		t.Fatalf("newPath should not exist after rollback: %v", statErr)
	}

	// Now re-capture and commit cleanly without injected error (rollback replaced rootPath's inode on APFS).
	failPlan.Verify = VerifyOptions{Disabled: true}
	if err := failPlan.Capture(); err != nil {
		t.Fatalf("re-Capture after rollback: %v", err)
	}
	res, err := failPlan.Commit()
	if err != nil || !res.Changed || len(res.Backups) != 3 {
		t.Fatalf("multi-file Commit failed: res=%+v err=%v", res, err)
	}

	// Verify root preserved BOM, CRLF, ordinary comment, Host *, and stripped auth=password.
	gotRoot, _ := os.ReadFile(rootPath)
	if !bytes.HasPrefix(gotRoot, importUTF8BOM) || !strings.Contains(string(gotRoot), "# root comment for web-1\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.1.0.1\r\nHost *\r\n") || strings.Contains(string(gotRoot), "auth=password") {
		t.Fatalf("unexpected overwritten root:\n%q", string(gotRoot))
	}
	// Verify sub preserved ordinary comment and keep-1.
	gotSub, _ := os.ReadFile(subPath)
	if !strings.Contains(string(gotSub), "# sub comment for db-1\n# sshc: tags=db group=core\nHost db-1\n    HostName 10.1.0.2\nHost keep-1\n") {
		t.Fatalf("unexpected overwritten sub:\n%q", string(gotSub))
	}
	// Verify newPath created with new-1.
	gotNew, _ := os.ReadFile(newPath)
	if !strings.Contains(string(gotNew), "# sshc: tags=fresh\nHost new-1\n    HostName 10.1.0.3\n") {
		t.Fatalf("unexpected new file:\n%q", string(gotNew))
	}

	// Single undo reverts ALL three files atomically (restoring root & sub, deleting newPath).
	afterTree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	undoPlan, err := Index(afterTree).UndoPlan()
	if err != nil {
		t.Fatalf("multi-file UndoPlan: %v", err)
	}
	if len(undoPlan.UndoFiles) != 3 {
		t.Fatalf("expected 3 UndoFiles, got %d", len(undoPlan.UndoFiles))
	}
	undoPlan.Verify = VerifyOptions{Disabled: true}
	if err := undoPlan.Capture(); err != nil {
		t.Fatalf("Undo Capture: %v", err)
	}
	if _, err := undoPlan.Commit(); err != nil {
		t.Fatalf("Undo Commit: %v", err)
	}
	if got, _ := os.ReadFile(rootPath); string(got) != origRoot {
		t.Fatalf("rootPath not restored by undo:\ngot:  %q\nwant: %q", string(got), origRoot)
	}
	if got, _ := os.ReadFile(subPath); string(got) != origSub {
		t.Fatalf("subPath not restored by undo:\ngot:  %q\nwant: %q", string(got), origSub)
	}
	if _, statErr := os.Stat(newPath); !os.IsNotExist(statErr) {
		t.Fatalf("newPath not deleted by undo: %v", statErr)
	}
}

func TestImportOverwriteErrorsAndConcurrentModification(t *testing.T) {
	home, _, sshDir := setupImportTestEnv(t)
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := strings.Join([]string{
		"Host dup-1",
		"    HostName 10.0.0.1",
		"Host dup-1",
		"    HostName 10.0.0.2",
		"Host shared-1 shared-2",
		"    HostName 10.0.0.3",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}

	// Without --overwrite: ambiguous & shared existing aliases are safely skipped, fresh-1 is added.
	skipPlan, err := Index(tree).PlanImport(ImportRequest{
		RawJSON: []byte(`[{"alias":"dup-1","hostname":"1.1.1.1"},{"alias":"shared-1","hostname":"2.2.2.2"},{"alias":"fresh-1","hostname":"3.3.3.3"}]`),
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("skip existing ambiguous/shared should succeed: %v", err)
	}
	if !slices.Equal(skipPlan.Skipped, []string{"dup-1", "shared-1"}) || !slices.Equal(skipPlan.Added, []string{"fresh-1"}) {
		t.Fatalf("unexpected skip plan: added=%v skipped=%v", skipPlan.Added, skipPlan.Skipped)
	}

	// With --overwrite: ambiguous_host rejects whole import (zero writes).
	_, err = Index(tree).PlanImport(ImportRequest{
		RawJSON:   []byte(`[{"alias":"fresh-1","hostname":"3.3.3.3"},{"alias":"dup-1","hostname":"1.1.1.1"}]`),
		Overwrite: true,
		HomeDir:   home,
	})
	assertHostErrorCode(t, err, "ambiguous_host")

	// With --overwrite: multi_alias_block rejects whole import (zero writes).
	_, err = Index(tree).PlanImport(ImportRequest{
		RawJSON:   []byte(`[{"alias":"fresh-1","hostname":"3.3.3.3"},{"alias":"shared-1","hostname":"2.2.2.2"}]`),
		Overwrite: true,
		HomeDir:   home,
	})
	assertHostErrorCode(t, err, "multi_alias_block")

	// Concurrent modification detected on Commit.
	if err := skipPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	modified := orig + "# external edit\n"
	if err := os.WriteFile(cfgPath, []byte(modified), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = skipPlan.Commit()
	assertHostErrorCode(t, err, "concurrent_modification")
	if got, _ := os.ReadFile(cfgPath); string(got) != modified {
		t.Fatal("concurrent modification was overwritten")
	}

	// Backup dir inside ~/.ssh rejected with write_failed.
	t.Setenv("XDG_STATE_HOME", sshDir)
	tree2, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	badBackupPlan, err := Index(tree2).PlanImport(ImportRequest{
		RawJSON: []byte(`[{"alias":"fresh-2","hostname":"4.4.4.4"}]`),
		HomeDir: home,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := badBackupPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	_, err = badBackupPlan.Commit()
	assertHostErrorCode(t, err, "write_failed")
	if got, _ := os.ReadFile(cfgPath); string(got) != modified {
		t.Fatal("config modified despite forbidden backup dir")
	}
}

func TestImportTargetFileValidationConditionalAndPruningCompat(t *testing.T) {
	home, stateDir, sshDir := setupImportTestEnv(t)
	confD := filepath.Join(sshDir, "conf.d")
	condD := filepath.Join(sshDir, "cond.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(condD, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	subPath := filepath.Join(confD, "work")
	if err := os.WriteFile(rootPath, []byte("Include conf.d/*\nHost base\n    HostName 10.0.0.1\n    Include cond.d/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subPath, []byte("Host sub-1\n    HostName 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// Invalid --file cases: empty, outside tree, hidden dot file under glob, directory.
	outside := filepath.Join(home, "outside.conf")
	dotHidden := filepath.Join(confD, ".hidden")
	for _, bad := range []string{"", "   ", outside, dotHidden, confD} {
		_, err := cat.PlanImport(ImportRequest{
			RawJSON:       []byte(`[{"alias":"x","hostname":"1.2.3.4"}]`),
			TargetFile:    bad,
			TargetFileSet: true,
			HomeDir:       home,
		})
		assertHostErrorCode(t, err, "invalid_value")
	}

	// Conditional-only Include target succeeds with conditional_include warning.
	condFile := filepath.Join(condD, "team.conf")
	condPlan, err := cat.PlanImport(ImportRequest{
		RawJSON:       []byte(`[{"alias":"cond-host","hostname":"10.2.0.1"}]`),
		TargetFile:    condFile,
		TargetFileSet: true,
		HomeDir:       home,
	})
	if err != nil {
		t.Fatalf("conditional include target failed: %v", err)
	}
	if len(condPlan.Warnings) != 1 || condPlan.Warnings[0].Code != "conditional_include" {
		t.Fatalf("expected conditional_include warning, got %+v", condPlan.Warnings)
	}

	// Multi-file import followed by >10 single-file edits on one side: history still loads cleanly
	// without half-undoing the pruned multi-file import transaction.
	multiPlan, err := cat.PlanImport(ImportRequest{
		RawJSON: []byte(`[
			{"alias":"base","hostname":"10.9.0.1"},
			{"alias":"sub-1","hostname":"10.9.0.2"}
		]`),
		Overwrite: true,
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("multiPlan: %v", err)
	}
	if err := multiPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := multiPlan.Commit(); err != nil {
		t.Fatal(err)
	}

	// Run 11 edits on rootPath so rootPath's record from the multi-file import is pruned (>10 per file),
	// then undo the 11th edit and verify history remains consistent.
	for i := 0; i < 11; i++ {
		tr, err := sc.LoadDefault(sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		p, err := Index(tr).Plan(Request{
			Command:  "set",
			Alias:    "base",
			Settings: []Setting{{Key: "Port", Value: strconv.Itoa(2200 + i)}},
			HomeDir:  home,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Capture(); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	backups, err := ListBackups("", BackupOptions{
		Getenv:      func(k string) string { if k == "XDG_STATE_HOME" { return stateDir }; return "" },
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("ListBackups after pruning: %v", err)
	}
	if len(backups.Backups) == 0 {
		t.Fatalf("ListBackups after pruning: expected non-empty backups")
	}

	tr, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	undoPlan, err := Index(tr).UndoPlan()
	if err != nil {
		t.Fatalf("UndoPlan after pruning: %v", err)
	}
	if undoPlan.Target != "set" {
		t.Fatalf("expected UndoPlan to target latest set, got %q", undoPlan.Target)
	}
}

func TestImportEdgeCasesPortCommentsIncludeAndSkippedPasswordWarning(t *testing.T) {
	// 1. Numeric Port comparison accepts leading-zero Port matching top-level port and preserves raw option string.
	parsed, err := ParseImportJSON([]byte(`[{"alias":"p1","port":2222,"options":[{"key":"Port","value":"02222"}]}]`))
	if err != nil {
		t.Fatalf("ParseImportJSON leading-zero port: %v", err)
	}
	validated, err := validateAllImportHosts(parsed)
	if err != nil {
		t.Fatalf("expected numerically equal Port 02222 == 2222 to pass: %v", err)
	}
	if len(validated) != 1 || len(validated[0].options) != 1 || validated[0].options[0].Value != "02222" {
		t.Fatalf("expected raw Port value preserved, got %+v", validated)
	}
	parsedMismatch, err := ParseImportJSON([]byte(`[{"alias":"p1","port":2223,"options":[{"key":"Port","value":"02222"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = validateAllImportHosts(parsedMismatch)
	assertHostErrorCode(t, err, "invalid_value")

	// 2. Overwriting a Host block preserves header inline comment, indented body comments, and Include directives.
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(sshDir, "extra.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(sshDir, "extra.d", "child.conf")
	if err := os.WriteFile(extraPath, []byte("Host from-child\n    HostName 10.9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	origRoot := strings.Join([]string{
		"# prelude note",
		"# sshc: tags=old",
		"Host web-1 # prod header comment",
		"    # leading body comment",
		"    Include extra.d/*",
		"    HostName 10.0.0.1",
		"    # trailing body comment",
		"    Port 22",
		"",
	}, "\n")
	if err := os.WriteFile(rootPath, []byte(origRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Index(tree).PlanImport(ImportRequest{
		RawJSON:     []byte(`[{"alias":"web-1","hostname":"10.0.0.99","port":2222,"meta":{"tags":["new"]}}]`),
		Overwrite:   true,
		HomeDir:     home,
		Getenv:      func(k string) string { if k == "XDG_STATE_HOME" { return stateDir }; return "" },
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("PlanImport overwrite with comments & Include: %v", err)
	}
	if !plan.Changed || !slices.Equal(plan.Overwritten, []string{"web-1"}) {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}
	gotRootBytes, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	gotRoot := string(gotRootBytes)
	for _, mustKeep := range []string{
		"# prelude note\n",
		"# sshc: tags=new\n",
		"Host web-1 # prod header comment\n",
		"    # leading body comment\n",
		"    Include extra.d/*\n",
		"    HostName 10.0.0.99\n",
		"    Port 2222\n",
		"    # trailing body comment\n",
	} {
		if !strings.Contains(gotRoot, mustKeep) {
			t.Fatalf("overwritten root missing %q:\n%s", mustKeep, gotRoot)
		}
	}
	if strings.Index(gotRoot, "Include extra.d/*") > strings.Index(gotRoot, "HostName 10.0.0.99") {
		t.Fatalf("leading Include should stay before imported options:\n%s", gotRoot)
	}
	reloaded, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	if !Index(reloaded).HasAlias("from-child") {
		t.Fatalf("expected included host from-child to remain reachable after overwrite")
	}

	// 3. password_not_imported warning is emitted even when host is skipped (default skip and byte-identical overwrite).
	for _, overwrite := range []bool{false, true} {
		p, err := Index(reloaded).PlanImport(ImportRequest{
			RawJSON:     []byte(`[{"alias":"web-1","hostname":"10.0.0.99","port":2222,"password":"example","meta":{"tags":["new"],"auth":"password"}}]`),
			Overwrite:   overwrite,
			HomeDir:     home,
			Getenv:      func(k string) string { if k == "XDG_STATE_HOME" { return stateDir }; return "" },
			UserHomeDir: func() (string, error) { return home, nil },
		})
		if err != nil {
			t.Fatalf("PlanImport skipped password (overwrite=%v): %v", overwrite, err)
		}
		if p.Changed || !slices.Equal(p.Skipped, []string{"web-1"}) {
			t.Fatalf("expected skipped no-op (overwrite=%v), got changed=%v skipped=%v", overwrite, p.Changed, p.Skipped)
		}
		if len(p.Warnings) != 1 || p.Warnings[0].Code != "password_not_imported" || p.Warnings[0].Alias != "web-1" {
			t.Fatalf("expected password_not_imported warning when skipped (overwrite=%v), got %+v", overwrite, p.Warnings)
		}
	}
}

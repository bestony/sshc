package schema_test

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hostexec"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/sshkey"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func compileDraft202012(t *testing.T, name string, raw []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("unmarshal schema %q: %v", name, err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	uri := "https://sshc.test/schemas/v1/" + strings.ReplaceAll(name, " ", "_") + ".json"
	if err := c.AddResource(uri, doc); err != nil {
		t.Fatalf("add resource %q: %v", name, err)
	}
	sch, err := c.Compile(uri)
	if err != nil {
		t.Fatalf("compile Draft 2020-12 schema %q: %v", name, err)
	}
	return sch
}

func validateInstance(t *testing.T, sch *jsonschema.Schema, raw []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("unmarshal JSON instance: %v\nraw: %s", err, string(raw))
	}
	return sch.Validate(inst)
}

func TestEmbeddedV1MatchesGenerated(t *testing.T) {
	generated, err := schema.GenerateV1()
	if err != nil {
		t.Fatalf("GenerateV1: %v", err)
	}
	embedded, err := schema.All(schema.VersionV1)
	if err != nil {
		t.Fatalf("All(v1): %v", err)
	}
	if !bytes.Equal(generated, embedded) {
		t.Fatalf("embedded v1.json drifted from Go structs; run `go generate ./internal/schema`")
	}

	specs := schema.V1Registry()
	names, err := schema.Names(schema.VersionV1)
	if err != nil {
		t.Fatalf("Names(v1): %v", err)
	}
	if len(names) != len(specs) {
		t.Fatalf("embedded schema count = %d, registry count = %d", len(names), len(specs))
	}
	for _, spec := range specs {
		want, err := schema.GenerateCommandV1(spec)
		if err != nil {
			t.Fatalf("GenerateCommandV1(%q): %v", spec.Name, err)
		}
		got, ok, err := schema.Get(schema.VersionV1, spec.Name)
		if err != nil || !ok {
			t.Fatalf("Get(v1, %q) = (%v, %v), want found", spec.Name, ok, err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("embedded single schema for %q drifted from GenerateCommandV1", spec.Name)
		}
	}
}

func TestAllV1SchemasCompileAndShareEnvelopeContract(t *testing.T) {
	names, err := schema.Names(schema.VersionV1)
	if err != nil {
		t.Fatalf("Names: %v", err)
	}
	if len(names) != 56 {
		t.Fatalf("expected 56 registered v1 schemas, got %d: %v", len(names), names)
	}

	var firstErrDef, firstWarnDef any
	for _, name := range names {
		raw, ok, err := schema.Get(schema.VersionV1, name)
		if err != nil || !ok {
			t.Fatalf("Get(%q) failed: ok=%v err=%v", name, ok, err)
		}
		sch := compileDraft202012(t, name, raw)

		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("json.Unmarshal(%q): %v", name, err)
		}
		if doc["$schema"] != schema.Draft202012 {
			t.Fatalf("%q: $schema = %v, want %q", name, doc["$schema"], schema.Draft202012)
		}
		defs, ok := doc["$defs"].(map[string]any)
		if !ok {
			t.Fatalf("%q: missing $defs", name)
		}
		errDef, ok := defs["error"]
		if !ok {
			t.Fatalf("%q: missing $defs.error", name)
		}
		warnDef, ok := defs["warning"]
		if !ok {
			t.Fatalf("%q: missing $defs.warning", name)
		}
		if firstErrDef == nil {
			firstErrDef = errDef
			firstWarnDef = warnDef
		} else {
			if !reflect.DeepEqual(firstErrDef, errDef) {
				t.Fatalf("%q: $defs.error differs from shared definition", name)
			}
			if !reflect.DeepEqual(firstWarnDef, warnDef) {
				t.Fatalf("%q: $defs.warning differs from shared definition", name)
			}
		}

		// Every object schema with "properties" must set additionalProperties: true.
		assertObjectAdditionalProperties(t, name, "$", doc)

		// Standard error envelope must validate for every single command.
		errPayload, _ := json.Marshal(schema.Envelope[struct{}]{
			Schema:   schema.EnvelopeV1,
			Command:  name,
			OK:       false,
			Data:     nil,
			Error:    &schema.ErrorDetail{Code: "invalid_usage", Message: "bad input"},
			Warnings: []schema.WarningItem{{Code: "unknown_key", Message: "ignored"}},
		})
		if err := validateInstance(t, sch, errPayload); err != nil {
			t.Fatalf("%q: valid error envelope failed validation: %v", name, err)
		}

		// Forward-compatibility: extra unknown keys in error envelope, error object, and warning object must pass.
		compatErr := map[string]any{
			"schema":  schema.EnvelopeV1,
			"command": name,
			"ok":      false,
			"data":    nil,
			"error": map[string]any{
				"code":        "read_failed",
				"message":     "boom",
				"future_hint": "retry",
			},
			"warnings": []any{
				map[string]any{"code": "w", "message": "m", "future_meta": 123},
			},
			"future_top_level": true,
		}
		compatBytes, _ := json.Marshal(compatErr)
		if err := validateInstance(t, sch, compatBytes); err != nil {
			t.Fatalf("%q: forward-compat extra fields failed validation: %v", name, err)
		}

		// Negative cases must be rejected.
		negatives := []struct {
			desc string
			body map[string]any
		}{
			{
				desc: "ok true with null data",
				body: map[string]any{"schema": schema.EnvelopeV1, "command": name, "ok": true, "data": nil, "warnings": []any{}},
			},
			{
				desc: "ok false missing error",
				body: map[string]any{"schema": schema.EnvelopeV1, "command": name, "ok": false, "data": nil, "warnings": []any{}},
			},
			{
				desc: "wrong command",
				body: map[string]any{"schema": schema.EnvelopeV1, "command": "__wrong__", "ok": false, "data": nil, "error": map[string]any{"code": "x", "message": "y"}, "warnings": []any{}},
			},
			{
				desc: "string warning instead of object",
				body: map[string]any{"schema": schema.EnvelopeV1, "command": name, "ok": false, "data": nil, "error": map[string]any{"code": "x", "message": "y"}, "warnings": []any{"plain string"}},
			},
		}
		for _, neg := range negatives {
			b, _ := json.Marshal(neg.body)
			if err := validateInstance(t, sch, b); err == nil {
				t.Fatalf("%q: negative case %q unexpectedly passed validation", name, neg.desc)
			}
		}
	}
}

func assertObjectAdditionalProperties(t *testing.T, cmd, path string, node any) {
	t.Helper()
	m, ok := node.(map[string]any)
	if !ok {
		if arr, isArr := node.([]any); isArr {
			for i, item := range arr {
				assertObjectAdditionalProperties(t, cmd, path+"["+string(rune('0'+i%10))+"]", item)
			}
		}
		return
	}
	if m["type"] == "object" {
		if _, hasProps := m["properties"]; hasProps {
			if ap, ok := m["additionalProperties"].(bool); !ok || !ap {
				t.Fatalf("%q at %s: object schema with properties must set additionalProperties: true, got %#v", cmd, path, m["additionalProperties"])
			}
		}
	}
	for k, v := range m {
		if k == "properties" || k == "$defs" {
			if sub, ok := v.(map[string]any); ok {
				for sk, sv := range sub {
					assertObjectAdditionalProperties(t, cmd, path+"."+k+"."+sk, sv)
				}
			}
			continue
		}
		if k == "oneOf" || k == "anyOf" || k == "allOf" || k == "items" {
			assertObjectAdditionalProperties(t, cmd, path+"."+k, v)
		}
	}
}

func TestExecSchemaAllowsDataOnError(t *testing.T) {
	execRaw, ok, err := schema.Get(schema.VersionV1, "exec")
	if err != nil || !ok {
		t.Fatalf("Get(exec): ok=%v err=%v", ok, err)
	}
	execSch := compileDraft202012(t, "exec", execRaw)

	exit0, exit255 := 0, 255
	errStr := "connection refused"
	sampleData := schema.ExecData{
		Command: []string{"uname", "-a"},
		Results: []hostexec.Result{
			{Alias: "web-1", Status: hostexec.StatusOK, ExitCode: &exit0, Stdout: "Linux\n", Stderr: "", DurationMS: 15, TimedOut: false, Error: nil},
			{Alias: "web-2", Status: hostexec.StatusUnreachable, ExitCode: &exit255, Stdout: "", Stderr: "Connection refused\n", DurationMS: 8, TimedOut: false, Error: &errStr},
		},
		Summary: hostexec.Summary{Total: 2, Succeeded: 1, Failed: 1, Unreachable: 1, TimedOut: 0},
	}

	okPayload, _ := json.Marshal(schema.Envelope[schema.ExecData]{
		Schema:   schema.EnvelopeV1,
		Command:  "exec",
		OK:       true,
		Data:     &sampleData,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, execSch, okPayload); err != nil {
		t.Fatalf("exec ok=true payload failed validation: %v", err)
	}

	partialFailPayload, _ := json.Marshal(schema.Envelope[schema.ExecData]{
		Schema:   schema.EnvelopeV1,
		Command:  "exec",
		OK:       false,
		Data:     &sampleData,
		Error:    &schema.ErrorDetail{Code: "remote_command_failed", Message: "1 of 2 hosts failed"},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, execSch, partialFailPayload); err != nil {
		t.Fatalf("exec ok=false with data failed validation: %v", err)
	}

	// Missing error when ok=false and data is present must still fail.
	missingErrPayload, _ := json.Marshal(schema.Envelope[schema.ExecData]{
		Schema:   schema.EnvelopeV1,
		Command:  "exec",
		OK:       false,
		Data:     &sampleData,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, execSch, missingErrPayload); err == nil {
		t.Fatalf("exec ok=false without error unexpectedly passed validation")
	}

	// Ordinary commands like `ls` must still reject non-null data on ok=false.
	lsRaw, ok, err := schema.Get(schema.VersionV1, "ls")
	if err != nil || !ok {
		t.Fatalf("Get(ls): ok=%v err=%v", ok, err)
	}
	lsSch := compileDraft202012(t, "ls", lsRaw)
	lsBadErr, _ := json.Marshal(map[string]any{
		"schema":   schema.EnvelopeV1,
		"command":  "ls",
		"ok":       false,
		"data":     map[string]any{"hosts": []any{}, "hidden_pattern_blocks": 0, "patterns": []any{}},
		"error":    map[string]any{"code": "read_failed", "message": "boom"},
		"warnings": []any{},
	})
	if err := validateInstance(t, lsSch, lsBadErr); err == nil {
		t.Fatalf("ls ok=false with non-null data unexpectedly passed validation")
	}

	// template show & template ls require boolean `builtin`.
	for _, tc := range []struct {
		cmd     string
		badData map[string]any
	}{
		{
			cmd: "template show",
			badData: map[string]any{
				"name":    "multiplex",
				"file":    "",
				"options": []any{},
			},
		},
		{
			cmd: "template ls",
			badData: map[string]any{
				"file":   "/tmp/templates.toml",
				"exists": false,
				"templates": []any{
					map[string]any{"name": "multiplex", "option_count": 3, "options": []any{}},
				},
			},
		},
	} {
		raw, ok, err := schema.Get(schema.VersionV1, tc.cmd)
		if err != nil || !ok {
			t.Fatalf("Get(%s): ok=%v err=%v", tc.cmd, ok, err)
		}
		sch := compileDraft202012(t, tc.cmd, raw)
		badPayload, _ := json.Marshal(map[string]any{
			"schema":   schema.EnvelopeV1,
			"command":  tc.cmd,
			"ok":       true,
			"data":     tc.badData,
			"warnings": []any{},
		})
		if err := validateInstance(t, sch, badPayload); err == nil {
			t.Fatalf("%s missing required builtin field unexpectedly passed validation", tc.cmd)
		}
	}
}

func TestKeyRotateSchemaAllowsDataOnError(t *testing.T) {
	rotRaw, ok, err := schema.Get(schema.VersionV1, "key rotate")
	if err != nil || !ok {
		t.Fatalf("Get(key rotate): ok=%v err=%v", ok, err)
	}
	rotSch := compileDraft202012(t, "key rotate", rotRaw)

	stoppedCopy := sshkey.RotateStepCopy
	hint := "Stopped at step copy."
	oldPriv := "/home/alice/.ssh/id_old"
	sample := sshkey.RotateResult{
		Alias:            "db-main",
		Host:             "10.0.0.5",
		User:             "deploy",
		Port:             22,
		File:             "/home/alice/.ssh/config",
		KeyType:          "ed25519",
		PassphraseMode:   "empty",
		NewKeyPath:       "/home/alice/.ssh/id_db-main_20261216",
		NewPublicKeyPath: "/home/alice/.ssh/id_db-main_20261216.pub",
		OldKeyPath:       &oldPriv,
		OldPublicKeyPath: "/home/alice/.ssh/id_old.pub",
		OldFingerprint:   "SHA256:oldfp",
		OtherHosts:       []string{},
		Changed:          true,
		NewKeyGenerated:  true,
		NewKeyInstalled:  true,
		TestLogin:        "failed",
		Steps: []sshkey.RotateStepState{
			{Step: sshkey.RotateStepGen, Status: "ok"},
			{Step: sshkey.RotateStepCopy, Status: "failed"},
			{Step: sshkey.RotateStepConfig, Status: "skipped"},
			{Step: sshkey.RotateStepRevoke, Status: "skipped"},
		},
		StoppedAt:        &stoppedCopy,
		ContinueHint:     &hint,
		ContinueCommands: []string{"sshc set db-main IdentityFile ~/.ssh/id_db-main_20261216"},
	}

	stepFailPayload, _ := json.Marshal(schema.Envelope[sshkey.RotateResult]{
		Schema:   schema.EnvelopeV1,
		Command:  "key rotate",
		OK:       false,
		Data:     &sample,
		Error:    &schema.ErrorDetail{Code: "test_login_failed", Message: "verification login failed"},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, rotSch, stepFailPayload); err != nil {
		t.Fatalf("key rotate ok=false with stopped_at data failed validation: %v", err)
	}

	missingErrPayload, _ := json.Marshal(schema.Envelope[sshkey.RotateResult]{
		Schema:   schema.EnvelopeV1,
		Command:  "key rotate",
		OK:       false,
		Data:     &sample,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, rotSch, missingErrPayload); err == nil {
		t.Fatalf("key rotate ok=false without error unexpectedly passed validation")
	}
}

func TestRecursiveAndSpecialSchemas(t *testing.T) {
	// Recursive FileNode <-> IncludeNode in `files`.
	filesRaw, ok, err := schema.Get(schema.VersionV1, "files")
	if err != nil || !ok {
		t.Fatalf("Get(files): %v %v", ok, err)
	}
	filesSch := compileDraft202012(t, "files", filesRaw)
	tree := hosts.FileTree{
		Exists: true,
		Root: &hosts.FileNode{
			Path:   "/tmp/config",
			Exists: true,
			Status: "loaded",
			Hosts:  1,
			Empty:  false,
			Includes: []hosts.IncludeNode{
				{
					Pattern:  "conf.d/*",
					Resolved: "/tmp/conf.d/*",
					Line:     1,
					Status:   "loaded",
					Files: []hosts.FileNode{
						{
							Path:     "/tmp/conf.d/a.conf",
							Exists:   true,
							Status:   "loaded",
							Hosts:    2,
							Includes: []hosts.IncludeNode{},
						},
					},
				},
			},
		},
	}
	b, _ := json.Marshal(schema.Envelope[hosts.FileTree]{
		Schema:   schema.EnvelopeV1,
		Command:  "files",
		OK:       true,
		Data:     &tree,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, filesSch, b); err != nil {
		t.Fatalf("recursive files tree failed validation: %v", err)
	}

	// TagData three states for backup (omitted, null, string).
	tagRaw, _, _ := schema.Get(schema.VersionV1, "tag")
	tagSch := compileDraft202012(t, "tag", tagRaw)
	changedFalse, changedTrue := false, true
	diffStr := "--- a\n+++ b\n"
	for _, sample := range []schema.TagData{
		{Alias: "web", File: "/cfg", Tags: []string{"prod"}},
		{Alias: "web", File: "/cfg", Tags: []string{"prod"}, Changed: &changedFalse, Backup: schema.Null[string]()},
		{Alias: "web", File: "/cfg", Tags: []string{"prod"}, Changed: &changedFalse, Backup: schema.Null[string](), Diff: &diffStr},
		{Alias: "web", File: "/cfg", Tags: []string{"prod"}, Changed: &changedTrue, Backup: schema.Some("/bak")},
	} {
		raw, _ := json.Marshal(schema.Envelope[schema.TagData]{
			Schema:   schema.EnvelopeV1,
			Command:  "tag",
			OK:       true,
			Data:     &sample,
			Warnings: []schema.WarningItem{},
		})
		if err := validateInstance(t, tagSch, raw); err != nil {
			t.Fatalf("tag sample failed validation: %v\nraw=%s", err, raw)
		}
	}

	// HelpData two mutually exclusive union shapes (CommandHelpData & MetaHelpData).
	helpRaw, _, _ := schema.Get(schema.VersionV1, "help")
	helpSch := compileDraft202012(t, "help", helpRaw)
	cmdHelp := schema.CommandHelpData{
		Name:         "sshc",
		Usage:        "sshc [command] [flags]",
		Commands:     []string{"ls", "schema"},
		Flags:        []string{"--json", "--schema"},
		ConfigFile:   schema.Null[string](),
		ConfigSource: "default",
	}
	b1, _ := json.Marshal(schema.Envelope[schema.CommandHelpData]{
		Schema:   schema.EnvelopeV1,
		Command:  "help",
		OK:       true,
		Data:     &cmdHelp,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, helpSch, b1); err != nil {
		t.Fatalf("CommandHelpData failed validation: %v", err)
	}
	metaHelp := schema.MetaHelpData{
		Name:    "sshc-meta",
		Section: "5",
		Summary: "metadata reference",
		Sections: []schema.MetaHelpSection{
			{Heading: "Syntax", Paragraphs: []string{"# sshc: tags=prod"}},
		},
		SeeAlso: []string{"sshc(1)"},
	}
	b2, _ := json.Marshal(schema.Envelope[schema.MetaHelpData]{
		Schema:   schema.EnvelopeV1,
		Command:  "help",
		OK:       true,
		Data:     &metaHelp,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, helpSch, b2); err != nil {
		t.Fatalf("MetaHelpData failed validation: %v", err)
	}

	// KnockMeta with keyring (sequence: null) inside `ls`.
	lsRaw, _, _ := schema.Get(schema.VersionV1, "ls")
	lsSch := compileDraft202012(t, "ls", lsRaw)
	lsData := schema.ListData{
		Hosts: []hosts.HostRecord{
			{
				Alias:    "web",
				Patterns: []string{"web"},
				Source:   hosts.HostSource{File: "/cfg", Line: 1, IncludeChain: []string{}},
				Meta: hosts.HostMeta{
					Tags:    []string{},
					Knock:   &hosts.KnockMeta{Store: "keyring", Sequence: nil},
					Tunnels: []hosts.TunnelMeta{},
					Extra:   map[string]string{},
				},
				Options: []hosts.HostOption{},
			},
		},
		HiddenPatternBlocks: 0,
		Patterns:            [][]string{},
	}
	b3, _ := json.Marshal(schema.Envelope[schema.ListData]{
		Schema:   schema.EnvelopeV1,
		Command:  "ls",
		OK:       true,
		Data:     &lsData,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, lsSch, b3); err != nil {
		t.Fatalf("ls with knock=keyring failed validation: %v\nraw=%s", err, b3)
	}

	// SettingsData & SettingsEditData with string, integer, and boolean SettingValue.
	settingsRaw, _, _ := schema.Get(schema.VersionV1, "settings")
	settingsSch := compileDraft202012(t, "settings", settingsRaw)
	cfgPath := "/tmp/config.toml"
	settingsData := schema.SettingsData{
		ConfigFile:   &cfgPath,
		ConfigExists: true,
		Items: []schema.SettingsItem{
			{Key: "color", Value: "auto", Default: "auto", Source: "default", SourceType: "default"},
			{Key: "backup", Value: 3, Default: 10, Source: "config.toml", SourceType: "file"},
			{Key: "ssh", Value: "/opt/ssh", Default: "ssh", Source: "config.toml", SourceType: "file"},
			{Key: "confirm_rm", Value: false, Default: true, Source: "config.toml", SourceType: "file"},
			{Key: "verify_write", Value: false, Default: true, Source: "config.toml", SourceType: "file"},
			{Key: "allow_exec", Value: true, Default: false, Source: "config.toml", SourceType: "file"},
			{Key: "update_check", Value: false, Default: true, Source: "SSHC_NO_UPDATE_CHECK", SourceType: "env"},
		},
		UnknownKeys: []string{},
	}
	b4, _ := json.Marshal(schema.Envelope[schema.SettingsData]{
		Schema:   schema.EnvelopeV1,
		Command:  "settings",
		OK:       true,
		Data:     &settingsData,
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, settingsSch, b4); err != nil {
		t.Fatalf("settings with boolean/integer/string failed validation: %v\nraw=%s", err, b4)
	}

	for _, cmdName := range []string{"settings set", "settings unset"} {
		editRaw, _, _ := schema.Get(schema.VersionV1, cmdName)
		editSch := compileDraft202012(t, cmdName, editRaw)
		var editData schema.SettingsEditData
		if cmdName == "settings set" {
			editData = schema.SettingsEditData{Key: "verify_write", Old: true, New: false, File: cfgPath, Changed: true}
		} else {
			editData = schema.SettingsEditData{Key: "allow_exec", Old: true, New: nil, File: cfgPath, Changed: true}
		}
		bEdit, _ := json.Marshal(schema.Envelope[schema.SettingsEditData]{
			Schema:   schema.EnvelopeV1,
			Command:  cmdName,
			OK:       true,
			Data:     &editData,
			Warnings: []schema.WarningItem{},
		})
		if err := validateInstance(t, editSch, bEdit); err != nil {
			t.Fatalf("%s with boolean failed validation: %v\nraw=%s", cmdName, err, bEdit)
		}
	}

	// Write command envelope with verify_skipped warning and config_rejected error.
	setRaw, ok, err := schema.Get(schema.VersionV1, "set")
	if err != nil || !ok {
		t.Fatalf("Get(set): ok=%v err=%v", ok, err)
	}
	setSch := compileDraft202012(t, "set", setRaw)
	warnSample, _ := json.Marshal(schema.Envelope[schema.EditData]{
		Schema:  schema.EnvelopeV1,
		Command: "set",
		OK:      true,
		Data: &schema.EditData{
			Alias:   "web",
			File:    "/cfg",
			Changed: true,
		},
		Warnings: []schema.WarningItem{
			{Code: "verify_skipped", Message: "ssh not found in PATH; skipped post-write ssh -G verification"},
		},
	})
	if err := validateInstance(t, setSch, warnSample); err != nil {
		t.Fatalf("set verify_skipped sample failed validation: %v\nraw=%s", err, warnSample)
	}
	rejectedSample, _ := json.Marshal(schema.Envelope[struct{}]{
		Schema:  schema.EnvelopeV1,
		Command: "set",
		OK:      false,
		Data:    nil,
		Error: &schema.ErrorDetail{
			Code:    "config_rejected",
			Message: "ssh rejected the updated config at line 2 and restored the original file: Bad port 'abc'",
		},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, setSch, rejectedSample); err != nil {
		t.Fatalf("set config_rejected sample failed validation: %v\nraw=%s", err, rejectedSample)
	}
}

func TestVersionCheckSchemaValidation(t *testing.T) {
	raw, ok, err := schema.Get(schema.VersionV1, "version")
	if err != nil || !ok {
		t.Fatalf("Get(version): ok=%v err=%v", ok, err)
	}
	verSch := compileDraft202012(t, "version", raw)

	validSamples := []struct {
		name string
		body any
	}{
		{
			name: "plain_version",
			body: schema.Envelope[schema.VersionData]{
				Schema:   schema.EnvelopeV1,
				Command:  "version",
				OK:       true,
				Data:     &schema.VersionData{Name: "sshc", Version: "1.0.0"},
				Warnings: []schema.WarningItem{},
			},
		},
		{
			name: "check_update_available_true",
			body: schema.Envelope[schema.VersionData]{
				Schema:  schema.EnvelopeV1,
				Command: "version",
				OK:      true,
				Data: &schema.VersionData{
					Name:            "sshc",
					Version:         "1.0.0",
					Latest:          "1.2.0",
					UpdateAvailable: schema.Some(true),
					ReleaseURL:      "https://github.com/bestony/sshc/releases/tag/v1.2.0",
				},
				Warnings: []schema.WarningItem{},
			},
		},
		{
			name: "check_update_available_false",
			body: schema.Envelope[schema.VersionData]{
				Schema:  schema.EnvelopeV1,
				Command: "version",
				OK:      true,
				Data: &schema.VersionData{
					Name:            "sshc",
					Version:         "1.2.0",
					Latest:          "1.2.0",
					UpdateAvailable: schema.Some(false),
					ReleaseURL:      "https://github.com/bestony/sshc/releases/tag/v1.2.0",
				},
				Warnings: []schema.WarningItem{},
			},
		},
		{
			name: "check_dev_update_available_null",
			body: schema.Envelope[schema.VersionData]{
				Schema:  schema.EnvelopeV1,
				Command: "version",
				OK:      true,
				Data: &schema.VersionData{
					Name:            "sshc",
					Version:         "0.0.0-dev",
					Latest:          "1.2.0",
					UpdateAvailable: schema.Null[bool](),
					ReleaseURL:      "https://github.com/bestony/sshc/releases/tag/v1.2.0",
				},
				Warnings: []schema.WarningItem{},
			},
		},
		{
			name: "check_error_unreachable",
			body: schema.Envelope[struct{}]{
				Schema:   schema.EnvelopeV1,
				Command:  "version",
				OK:       false,
				Data:     nil,
				Error:    &schema.ErrorDetail{Code: "unreachable", Message: "Unable to reach GitHub release API"},
				Warnings: []schema.WarningItem{},
			},
		},
		{
			name: "check_error_update_check_failed",
			body: schema.Envelope[struct{}]{
				Schema:   schema.EnvelopeV1,
				Command:  "version",
				OK:       false,
				Data:     nil,
				Error:    &schema.ErrorDetail{Code: "update_check_failed", Message: "Failed to check latest release"},
				Warnings: []schema.WarningItem{},
			},
		},
	}

	for _, tc := range validSamples {
		b, err := json.Marshal(tc.body)
		if err != nil {
			t.Fatalf("%s marshal: %v", tc.name, err)
		}
		if err := validateInstance(t, verSch, b); err != nil {
			t.Fatalf("%s failed validation: %v\nraw=%s", tc.name, err, b)
		}
	}

	invalidSamples := []struct {
		name string
		raw  string
	}{
		{
			name: "update_available_wrong_type_string",
			raw:  `{"schema":"sshc/v1","command":"version","ok":true,"data":{"name":"sshc","version":"1.0.0","latest":"1.2.0","update_available":"yes","release_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"},"warnings":[]}`,
		},
		{
			name: "error_with_non_null_data",
			raw:  `{"schema":"sshc/v1","command":"version","ok":false,"data":{"name":"sshc","version":"1.0.0"},"error":{"code":"unreachable","message":"offline"},"warnings":[]}`,
		},
	}
	for _, tc := range invalidSamples {
		if err := validateInstance(t, verSch, []byte(tc.raw)); err == nil {
			t.Fatalf("%s unexpectedly passed validation", tc.name)
		}
	}
}

func TestVersionLookupErrors(t *testing.T) {
	if !schema.SupportedVersion("v1") {
		t.Fatal("v1 should be supported")
	}
	for _, bad := range []string{"", "v2", "sshc/v1", "V1"} {
		if schema.SupportedVersion(bad) {
			t.Fatalf("%q should not be supported", bad)
		}
		if _, err := schema.All(bad); err == nil {
			t.Fatalf("All(%q) expected error", bad)
		}
		if _, _, err := schema.Get(bad, "ls"); err == nil {
			t.Fatalf("Get(%q, ls) expected error", bad)
		}
		if _, err := schema.Names(bad); err == nil {
			t.Fatalf("Names(%q) expected error", bad)
		}
	}
}

func TestRuntimeBinaryHasNoJSONSchemaValidatorDependency(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/sshc")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/sshc: %v", err)
	}
	deps := strings.Fields(string(out))
	if slices.ContainsFunc(deps, func(p string) bool {
		return strings.Contains(p, "santhosh-tekuri/jsonschema")
	}) {
		t.Fatalf("test-only jsonschema validator leaked into ./cmd/sshc runtime dependencies")
	}
}

func TestJumpChainSchemaValidationPositiveAndNegative(t *testing.T) {
	// 1. show schema: jump_chain required string array.
	showRaw, ok, err := schema.Get(schema.VersionV1, "show")
	if err != nil || !ok {
		t.Fatalf("Get(show): ok=%v err=%v", ok, err)
	}
	showSch := compileDraft202012(t, "show", showRaw)

	for _, chain := range [][]string{{}, {"web-1", "bastion", "edge"}} {
		b, _ := json.Marshal(schema.Envelope[schema.ShowData]{
			Schema:  schema.EnvelopeV1,
			Command: "show",
			OK:      true,
			Data: &schema.ShowData{
				Alias:         "web-1",
				File:          "/cfg",
				Line:          1,
				Tags:          []string{},
				Group:         "",
				Tunnels:       []hosts.TunnelMeta{},
				JumpChain:     chain,
				EffectiveMode: "static",
				Reason:        "no_effective",
				Options:       []*hosts.Option{},
			},
			Warnings: []schema.WarningItem{},
		})
		if err := validateInstance(t, showSch, b); err != nil {
			t.Fatalf("show jump_chain=%v failed validation: %v", chain, err)
		}
	}

	for _, bad := range []struct {
		name string
		raw  string
	}{
		{
			name: "show_missing_jump_chain",
			raw:  `{"schema":"sshc/v1","command":"show","ok":true,"data":{"alias":"web-1","file":"/cfg","line":1,"tags":[],"group":"","knock":null,"knock_delay":null,"tunnels":[],"effectiveMode":"static","reason":"no_effective","options":[]},"warnings":[]}`,
		},
		{
			name: "show_non_string_jump_chain_item",
			raw:  `{"schema":"sshc/v1","command":"show","ok":true,"data":{"alias":"web-1","file":"/cfg","line":1,"tags":[],"group":"","knock":null,"knock_delay":null,"tunnels":[],"jump_chain":["web-1",123],"effectiveMode":"static","reason":"no_effective","options":[]},"warnings":[]}`,
		},
	} {
		if err := validateInstance(t, showSch, []byte(bad.raw)); err == nil {
			t.Fatalf("%s unexpectedly passed validation", bad.name)
		}
	}

	// 2. check schema: via_jump boolean & jump_host string|null required on each result.
	checkRaw, ok, err := schema.Get(schema.VersionV1, "check")
	if err != nil || !ok {
		t.Fatalf("Get(check): ok=%v err=%v", ok, err)
	}
	checkSch := compileDraft202012(t, "check", checkRaw)

	hop := "edge"
	checkOK, _ := json.Marshal(schema.Envelope[schema.CheckData]{
		Schema:  schema.EnvelopeV1,
		Command: "check",
		OK:      true,
		Data: &schema.CheckData{
			Results: []netprobe.Result{
				{Alias: "direct", Host: "10.0.0.1", Port: 22, Status: netprobe.StatusOpen, LatencyMS: 5, ViaJump: false, JumpHost: nil},
				{Alias: "web-1", Host: "203.0.113.10", Port: 2222, Status: netprobe.StatusOpen, LatencyMS: 12, ViaJump: true, JumpHost: &hop},
			},
			Summary: netprobe.Summary{Total: 2, Open: 2, Unreachable: 0},
		},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, checkSch, checkOK); err != nil {
		t.Fatalf("check via_jump payload failed validation: %v", err)
	}

	for _, bad := range []struct {
		name string
		raw  string
	}{
		{
			name: "check_missing_via_jump",
			raw:  `{"schema":"sshc/v1","command":"check","ok":true,"data":{"results":[{"alias":"web-1","host":"10.0.0.1","port":22,"status":"open","latency_ms":5,"error":null,"knock_configured":false,"jump_host":null}],"summary":{"total":1,"open":1,"unreachable":0}},"warnings":[]}`,
		},
		{
			name: "check_via_jump_wrong_type",
			raw:  `{"schema":"sshc/v1","command":"check","ok":true,"data":{"results":[{"alias":"web-1","host":"10.0.0.1","port":22,"status":"open","latency_ms":5,"error":null,"knock_configured":false,"via_jump":"yes","jump_host":"edge"}],"summary":{"total":1,"open":1,"unreachable":0}},"warnings":[]}`,
		},
		{
			name: "check_jump_host_wrong_type",
			raw:  `{"schema":"sshc/v1","command":"check","ok":true,"data":{"results":[{"alias":"web-1","host":"10.0.0.1","port":22,"status":"open","latency_ms":5,"error":null,"knock_configured":false,"via_jump":true,"jump_host":42}],"summary":{"total":1,"open":1,"unreachable":0}},"warnings":[]}`,
		},
	} {
		if err := validateInstance(t, checkSch, []byte(bad.raw)); err == nil {
			t.Fatalf("%s unexpectedly passed validation", bad.name)
		}
	}

	// 3. doctor schema: all 4 jump finding codes validate cleanly.
	docRaw, ok, err := schema.Get(schema.VersionV1, "doctor")
	if err != nil || !ok {
		t.Fatalf("Get(doctor): ok=%v err=%v", ok, err)
	}
	docSch := compileDraft202012(t, "doctor", docRaw)
	fPath := "/home/user/.ssh/config"
	l2, l4, l6, l8 := 2, 4, 6, 8
	docPayload, _ := json.Marshal(schema.Envelope[hosts.DoctorReport]{
		Schema:  schema.EnvelopeV1,
		Command: "doctor",
		OK:      true,
		Data: &hosts.DoctorReport{
			ConfigFile: fPath,
			Exists:     true,
			Strict:     false,
			Findings: []hosts.DoctorFinding{
				{Severity: hosts.SeverityError, Code: "jump_host_missing", File: &fPath, Line: &l2, Aliases: []string{"web"}, Message: "missing", Hint: "fix"},
				{Severity: hosts.SeverityError, Code: "jump_cycle", File: &fPath, Line: &l4, Aliases: []string{"A", "B"}, Message: "cycle", Hint: "break"},
				{Severity: hosts.SeverityError, Code: "proxy_conflict", File: &fPath, Line: &l6, Aliases: []string{"c"}, Message: "conflict", Hint: "keep one"},
				{Severity: hosts.SeverityWarn, Code: "jump_depth_exceeded", File: &fPath, Line: &l8, Aliases: []string{"deep"}, Message: "deep", Hint: "simplify"},
			},
			Summary: hosts.DoctorSummary{Error: 3, Warn: 1, Info: 0, Total: 4},
		},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, docSch, docPayload); err != nil {
		t.Fatalf("doctor jump findings failed validation: %v", err)
	}
}

func TestCodeDataSchemaValidation(t *testing.T) {
	raw, ok, err := schema.Get(schema.VersionV1, "code")
	if err != nil || !ok {
		t.Fatalf("Get(code): ok=%v err=%v", ok, err)
	}
	sch := compileDraft202012(t, "code", raw)

	// 1. Success without remote path (path: null)
	noPathPayload, _ := json.Marshal(schema.Envelope[schema.CodeData]{
		Schema:  schema.EnvelopeV1,
		Command: "code",
		OK:      true,
		Data: &schema.CodeData{
			Alias:      "web-1",
			Remote:     "ssh-remote+web-1",
			Path:       nil,
			Executable: "/usr/bin/code",
			Argv:       []string{"/usr/bin/code", "--remote", "ssh-remote+web-1"},
			Command:    "/usr/bin/code --remote ssh-remote+web-1",
		},
		Warnings: []schema.WarningItem{},
	})
	if err := validateInstance(t, sch, noPathPayload); err != nil {
		t.Fatalf("code no-path payload failed validation: %v", err)
	}

	// 2. Success with remote path and warnings
	rp := "/srv/app"
	withPathPayload, _ := json.Marshal(schema.Envelope[schema.CodeData]{
		Schema:  schema.EnvelopeV1,
		Command: "code",
		OK:      true,
		Data: &schema.CodeData{
			Alias:      "web-1",
			Remote:     "ssh-remote+web-1",
			Path:       &rp,
			Executable: "/usr/bin/code",
			Argv:       []string{"/usr/bin/code", "--remote", "ssh-remote+web-1", "/srv/app"},
			Command:    "/usr/bin/code --remote ssh-remote+web-1 /srv/app",
		},
		Warnings: []schema.WarningItem{
			{Code: "custom_config_not_passed_to_vscode", Message: "custom config notice"},
			{Code: "sshc_not_in_path", Message: "sshc not in PATH"},
		},
	})
	if err := validateInstance(t, sch, withPathPayload); err != nil {
		t.Fatalf("code with-path payload failed validation: %v", err)
	}

	// 3. Failure payloads (code_not_found, host_not_found, launch_failed)
	for _, code := range []string{"code_not_found", "host_not_found", "launch_failed"} {
		errPayload, _ := json.Marshal(schema.Envelope[schema.CodeData]{
			Schema:   schema.EnvelopeV1,
			Command:  "code",
			OK:       false,
			Data:     nil,
			Error:    &schema.ErrorDetail{Code: code, Message: "error detail"},
			Warnings: []schema.WarningItem{},
		})
		if err := validateInstance(t, sch, errPayload); err != nil {
			t.Fatalf("code error (%s) failed validation: %v", code, err)
		}
	}

	// 4. Forward-compatible unknown fields at envelope top-level and inside data
	fwdRaw := `{"schema":"sshc/v1","command":"code","ok":true,"future_top":123,"data":{"alias":"web-1","remote":"ssh-remote+web-1","path":"/srv/app","executable":"/usr/bin/code","argv":["/usr/bin/code","--remote","ssh-remote+web-1","/srv/app"],"command":"/usr/bin/code --remote ssh-remote+web-1 /srv/app","future_field":"ok"},"warnings":[]}`
	if err := validateInstance(t, sch, []byte(fwdRaw)); err != nil {
		t.Fatalf("code forward-compatible payload failed validation: %v", err)
	}

	// 5. Malformed payloads must be rejected
	for _, bad := range []struct {
		name string
		raw  string
	}{
		{"ok_true_data_null", `{"schema":"sshc/v1","command":"code","ok":true,"data":null,"warnings":[]}`},
		{"ok_false_data_non_null", `{"schema":"sshc/v1","command":"code","ok":false,"data":{"alias":"web-1","remote":"ssh-remote+web-1","path":null,"executable":"/usr/bin/code","argv":[],"command":""},"error":{"code":"launch_failed","message":"boom"},"warnings":[]}`},
		{"ok_false_missing_error", `{"schema":"sshc/v1","command":"code","ok":false,"data":null,"warnings":[]}`},
		{"missing_remote_field", `{"schema":"sshc/v1","command":"code","ok":true,"data":{"alias":"web-1","path":null,"executable":"/usr/bin/code","argv":[],"command":""},"warnings":[]}`},
		{"wrong_command_name", `{"schema":"sshc/v1","command":"cmd","ok":true,"data":{"alias":"web-1","remote":"ssh-remote+web-1","path":null,"executable":"/usr/bin/code","argv":[],"command":""},"warnings":[]}`},
	} {
		if err := validateInstance(t, sch, []byte(bad.raw)); err == nil {
			t.Fatalf("code bad payload %s unexpectedly passed validation", bad.name)
		}
	}
}

package settings

import (
	"bytes"
	"errors"
	"testing"
)

func mustDesc(t *testing.T, key string) KeyDescriptor {
	t.Helper()
	d, ok := LookupDescriptor(key)
	if !ok {
		t.Fatalf("missing descriptor %q", key)
	}
	return d
}

func TestEditTopLevelTOMLLosslessRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("replace_in_place_preserves_bom_crlf_comments_spacing_unknown_and_tables", func(t *testing.T) {
		in := []byte("\xef\xbb\xbf# top header\r\n\r\n  color  =  \"auto\"  # keep inline\r\nunknown_key = true\r\n\r\n# future section\r\n[future]\r\ncolor = \"always\"\r\nflag = 1\r\n")
		want := []byte("\xef\xbb\xbf# top header\r\n\r\n  color  =  \"never\"  # keep inline\r\nunknown_key = true\r\n\r\n# future section\r\n[future]\r\ncolor = \"always\"\r\nflag = 1\r\n")

		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorNever)
		if err != nil {
			t.Fatalf("editTopLevelTOML err = %v", err)
		}
		if !out.Changed || out.Old != ColorAuto {
			t.Fatalf("outcome = %+v, want Changed=true Old=auto", out)
		}
		if !bytes.Equal(out.After, want) {
			t.Fatalf("After mismatch:\ngot:  %q\nwant: %q", string(out.After), string(want))
		}
	})

	t.Run("insert_absent_key_before_first_table_after_existing_top_keys", func(t *testing.T) {
		in := []byte("\xef\xbb\xbf# header\r\ncolor = \"never\" # keep\r\n\r\n# section note\r\n[future]\r\nflag = 1\r\n")
		want := []byte("\xef\xbb\xbf# header\r\ncolor = \"never\" # keep\r\ndeprecated = \"error\"\r\n\r\n# section note\r\n[future]\r\nflag = 1\r\n")

		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "deprecated"), false, PolicyError)
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !out.Changed || out.Old != nil {
			t.Fatalf("outcome = %+v, want Changed=true Old=nil", out)
		}
		if !bytes.Equal(out.After, want) {
			t.Fatalf("After mismatch:\ngot:  %q\nwant: %q", string(out.After), string(want))
		}
	})

	t.Run("insert_absent_key_before_first_table_when_no_top_keys_exist", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "table_at_start",
				in:   "[future]\nflag = 1\n",
				want: "compat = 1\n[future]\nflag = 1\n",
			},
			{
				name: "bom_table_at_start_crlf",
				in:   "\xef\xbb\xbf[future]\r\nflag = 1\r\n",
				want: "\xef\xbb\xbfcompat = 1\r\n[future]\r\nflag = 1\r\n",
			},
			{
				name: "comment_blank_then_table",
				in:   "# file header\n\n[future]\nflag = 1\n",
				want: "# file header\ncompat = 1\n\n[future]\nflag = 1\n",
			},
			{
				name: "comment_directly_before_table",
				in:   "# section\n[future]\nflag = 1\n",
				want: "# section\ncompat = 1\n[future]\nflag = 1\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out, err := editTopLevelTOML([]byte(tc.in), true, "/tmp/config.toml", mustDesc(t, "compat"), false, 1)
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if !out.Changed || !bytes.Equal(out.After, []byte(tc.want)) {
					t.Fatalf("got %q (changed=%v), want %q", string(out.After), out.Changed, tc.want)
				}
			})
		}
	})

	t.Run("append_to_file_without_tables_and_without_trailing_newline", func(t *testing.T) {
		in := []byte("color = \"never\"")
		want := []byte("color = \"never\"\ndeprecated = \"silent\"\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "deprecated"), false, PolicySilent)
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !out.Changed || !bytes.Equal(out.After, want) {
			t.Fatalf("got %q, want %q", string(out.After), string(want))
		}
	})

	t.Run("replace_last_line_without_trailing_newline_preserves_eof", func(t *testing.T) {
		in := []byte("# note\ncolor = \"auto\"")
		want := []byte("# note\ncolor = \"always\"")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorAlways)
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !out.Changed || !bytes.Equal(out.After, want) {
			t.Fatalf("got %q, want %q", string(out.After), string(want))
		}
	})

	t.Run("quoted_keys_and_multiline_unknown_values_do_not_confuse_scanner", func(t *testing.T) {
		in := []byte(
			"note = \"\"\"\n[not_a_table]\ncolor = \"fake\"\n\"\"\"\n" +
				"arr = [\n  \"[still_not_a_table]\",\n  # [commented_table]\n  1,\n]\n" +
				"\"color\" = 'auto' # quoted key\n" +
				"[real_table]\ncolor = \"always\"\n",
		)
		want := []byte(
			"note = \"\"\"\n[not_a_table]\ncolor = \"fake\"\n\"\"\"\n" +
				"arr = [\n  \"[still_not_a_table]\",\n  # [commented_table]\n  1,\n]\n" +
				"\"color\" = \"never\" # quoted key\n" +
				"[real_table]\ncolor = \"always\"\n",
		)
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorNever)
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !out.Changed || out.Old != ColorAuto || !bytes.Equal(out.After, want) {
			t.Fatalf("got changed=%v old=%v after=%q", out.Changed, out.Old, string(out.After))
		}
	})

	t.Run("idempotent_set_and_unset", func(t *testing.T) {
		in := []byte("color = 'never' # literal string already equals never\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorNever)
		if err != nil || out.Changed || out.Old != ColorNever || !bytes.Equal(out.After, in) {
			t.Fatalf("idempotent set: out=%+v err=%v", out, err)
		}

		// Unset absent key in existing file -> no-op.
		out, err = editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "compat"), true, nil)
		if err != nil || out.Changed || out.Old != nil || !bytes.Equal(out.After, in) {
			t.Fatalf("idempotent unset existing file: out=%+v err=%v", out, err)
		}

		// Unset when file does not exist -> no-op.
		out, err = editTopLevelTOML(nil, false, "/tmp/config.toml", mustDesc(t, "color"), true, nil)
		if err != nil || out.Changed || out.Old != nil || out.After != nil {
			t.Fatalf("idempotent unset missing file: out=%+v err=%v", out, err)
		}
	})

	t.Run("unset_removes_only_target_line_preserving_rest", func(t *testing.T) {
		in := []byte("\xef\xbb\xbf# header\r\ncolor = \"never\"\r\ndeprecated = \"error\" # drop\r\ncompat = 1\r\n")
		want := []byte("\xef\xbb\xbf# header\r\ncolor = \"never\"\r\ncompat = 1\r\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "deprecated"), true, nil)
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !out.Changed || out.Old != PolicyError || !bytes.Equal(out.After, want) {
			t.Fatalf("got changed=%v old=%v after=%q, want %q", out.Changed, out.Old, string(out.After), string(want))
		}

		// Unset only line with BOM leaves BOM-only valid empty TOML.
		onlyBOM := []byte("\xef\xbb\xbfcolor = \"never\"")
		out, err = editTopLevelTOML(onlyBOM, true, "/tmp/config.toml", mustDesc(t, "color"), true, nil)
		if err != nil || !out.Changed || !bytes.Equal(out.After, utf8BOM) {
			t.Fatalf("BOM-only unset: out=%+v err=%v", out, err)
		}
	})

	t.Run("repair_or_unset_invalid_single_key_value_in_valid_toml", func(t *testing.T) {
		in := []byte("# keep\ncolor = \"red\" # bad enum\ncompat = \"1\"\nunknown = 42\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorNever)
		if err != nil {
			t.Fatalf("repair color err = %v", err)
		}
		if !out.Changed || out.Old != "red" {
			t.Fatalf("repair color out = %+v", out)
		}
		want := []byte("# keep\ncolor = \"never\" # bad enum\ncompat = \"1\"\nunknown = 42\n")
		if !bytes.Equal(out.After, want) {
			t.Fatalf("repair color after = %q, want %q", string(out.After), string(want))
		}

		// Repair wrong type string -> int on compat.
		out2, err := editTopLevelTOML(out.After, true, "/tmp/config.toml", mustDesc(t, "compat"), false, 1)
		if err != nil || !out2.Changed || out2.Old != "1" {
			t.Fatalf("repair compat out=%+v err=%v", out2, err)
		}
		want2 := []byte("# keep\ncolor = \"never\" # bad enum\ncompat = 1\nunknown = 42\n")
		if !bytes.Equal(out2.After, want2) {
			t.Fatalf("repair compat after = %q, want %q", string(out2.After), string(want2))
		}

		// Repair multiline array wrong type.
		arrIn := []byte("color = [\n  \"red\",\n  \"blue\"\n] # inline\nunknown = 1\n")
		out3, err := editTopLevelTOML(arrIn, true, "/tmp/config.toml", mustDesc(t, "color"), false, ColorAuto)
		if err != nil || !out3.Changed {
			t.Fatalf("repair array out=%+v err=%v", out3, err)
		}
		want3 := []byte("color = \"auto\" # inline\nunknown = 1\n")
		if !bytes.Equal(out3.After, want3) {
			t.Fatalf("repair array after = %q, want %q", string(out3.After), string(want3))
		}
	})

	t.Run("bool_keys_lossless_bom_crlf_comments_and_tables", func(t *testing.T) {
		in := []byte("\xef\xbb\xbf# top comment\r\nverify_write = true # keep inline\r\n\r\n[future]\r\nverify_write = false\r\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "verify_write"), false, false)
		if err != nil || !out.Changed || out.Old != true {
			t.Fatalf("set verify_write=false: out=%+v err=%v", out, err)
		}
		want := []byte("\xef\xbb\xbf# top comment\r\nverify_write = false # keep inline\r\n\r\n[future]\r\nverify_write = false\r\n")
		if !bytes.Equal(out.After, want) {
			t.Fatalf("after = %q, want %q", string(out.After), string(want))
		}

		// Insert allow_exec = true before [future] preserving CRLF and comments.
		out2, err := editTopLevelTOML(out.After, true, "/tmp/config.toml", mustDesc(t, "allow_exec"), false, true)
		if err != nil || !out2.Changed || out2.Old != nil {
			t.Fatalf("set allow_exec=true: out=%+v err=%v", out2, err)
		}
		want2 := []byte("\xef\xbb\xbf# top comment\r\nverify_write = false # keep inline\r\nallow_exec = true\r\n\r\n[future]\r\nverify_write = false\r\n")
		if !bytes.Equal(out2.After, want2) {
			t.Fatalf("after2 = %q, want %q", string(out2.After), string(want2))
		}

		// Unset allow_exec returns byte-for-byte to want.
		out3, err := editTopLevelTOML(out2.After, true, "/tmp/config.toml", mustDesc(t, "allow_exec"), true, nil)
		if err != nil || !out3.Changed || out3.Old != true || !bytes.Equal(out3.After, want) {
			t.Fatalf("unset allow_exec: out=%+v err=%v", out3, err)
		}

		// Repair string-typed verify_write = "false" to bare boolean literal.
		badType := []byte("verify_write = \"false\" # repair\n")
		out4, err := editTopLevelTOML(badType, true, "/tmp/config.toml", mustDesc(t, "verify_write"), false, false)
		if err != nil || !out4.Changed || out4.Old != "false" {
			t.Fatalf("repair verify_write: out=%+v err=%v", out4, err)
		}
		if string(out4.After) != "verify_write = false # repair\n" {
			t.Fatalf("repaired = %q", string(out4.After))
		}
	})

	t.Run("lossless_roundtrip_for_backup_ssh_windows_path_and_confirm_rm", func(t *testing.T) {
		in := []byte("\xef\xbb\xbf# top\r\n  backup  =  \"abc\"  # keep\r\nssh = 'ssh' # keep2\r\nconfirm_rm = true\r\n\r\n[future]\r\nx = 1\r\n")
		out, err := editTopLevelTOML(in, true, "/tmp/config.toml", mustDesc(t, "backup"), false, 3)
		if err != nil || !out.Changed || out.Old != "abc" {
			t.Fatalf("set backup: out=%+v err=%v", out, err)
		}
		out, err = editTopLevelTOML(out.After, true, "/tmp/config.toml", mustDesc(t, "ssh"), false, `C:\Program Files\OpenSSH\ssh.exe`)
		if err != nil || !out.Changed || out.Old != "ssh" {
			t.Fatalf("set ssh: out=%+v err=%v", out, err)
		}
		out, err = editTopLevelTOML(out.After, true, "/tmp/config.toml", mustDesc(t, "confirm_rm"), false, false)
		if err != nil || !out.Changed || out.Old != true {
			t.Fatalf("set confirm_rm: out=%+v err=%v", out, err)
		}
		want := []byte("\xef\xbb\xbf# top\r\n  backup  =  3  # keep\r\nssh = \"C:\\\\Program Files\\\\OpenSSH\\\\ssh.exe\" # keep2\r\nconfirm_rm = false\r\n\r\n[future]\r\nx = 1\r\n")
		if !bytes.Equal(out.After, want) {
			t.Fatalf("after mismatch:\ngot:  %q\nwant: %q", string(out.After), string(want))
		}
		// Idempotent repeat of Windows path ssh must report Changed=false.
		idem, err := editTopLevelTOML(out.After, true, "/tmp/config.toml", mustDesc(t, "ssh"), false, `C:\Program Files\OpenSSH\ssh.exe`)
		if err != nil || idem.Changed {
			t.Fatalf("idempotent ssh: out=%+v err=%v", idem, err)
		}
	})

	t.Run("reject_syntax_errors_and_table_or_dotted_key_conflicts_with_invalid_config", func(t *testing.T) {
		cases := []struct {
			name     string
			in       string
			wantLine int
		}{
			{name: "unclosed_array", in: "deprecated = \"warn\"\ncolor = [unclosed\n", wantLine: 2},
			{name: "unclosed_string", in: "color = \"never\n", wantLine: 1},
			{name: "duplicate_key", in: "color = \"auto\"\ncolor = \"never\"\n", wantLine: 2},
			{name: "table_conflict", in: "[color]\nmode = \"auto\"\n", wantLine: 0},
			{name: "dotted_key_conflict", in: "color.mode = \"auto\"\n", wantLine: 0},
		}
		for _, tc := range cases {
			for _, unset := range []bool{false, true} {
				_, err := editTopLevelTOML([]byte(tc.in), true, "/tmp/config.toml", mustDesc(t, "color"), unset, ColorNever)
				var se *Error
				if !errors.As(err, &se) || se.Code != "invalid_config" {
					t.Fatalf("%s unset=%v: err=%v, want invalid_config", tc.name, unset, err)
				}
				if tc.wantLine > 0 && se.Line != tc.wantLine {
					t.Fatalf("%s unset=%v: line=%d, want %d", tc.name, unset, se.Line, tc.wantLine)
				}
			}
		}
	})
}

func FuzzEditTopLevelTOML(f *testing.F) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("\xef\xbb\xbf"),
		[]byte("color = \"auto\"\n"),
		[]byte("\xef\xbb\xbf# c\r\ncolor = 'never' # inline\r\n[t]\r\na = 1\r\n"),
		[]byte("note = \"\"\"\n[fake]\n\"\"\"\ncompat = 0\n"),
		[]byte("arr = [\n  \"[fake]\",\n  # comment\n]\ndeprecated = \"warn\"\n"),
		[]byte("[color]\nmode = \"auto\"\n"),
		[]byte("color.mode = \"auto\"\n"),
		[]byte("color = [broken\n"),
		[]byte("\"color\" = \"always\"\n"),
	}
	for _, s := range seeds {
		f.Add(s, uint8(0), false)
		f.Add(s, uint8(1), true)
		f.Add(s, uint8(2), false)
	}

	keys := []string{"color", "deprecated", "compat", "verify_write", "allow_exec"}
	vals := []any{ColorNever, PolicyError, 1, false, true}

	f.Fuzz(func(t *testing.T, raw []byte, keyIdx uint8, unset bool) {
		idx := int(keyIdx) % len(keys)
		desc, ok := LookupDescriptor(keys[idx])
		if !ok {
			t.Fatal("missing descriptor")
		}
		out, err := editTopLevelTOML(raw, true, "fuzz.toml", desc, unset, vals[idx])
		if err != nil {
			var se *Error
			if !errors.As(err, &se) {
				t.Fatalf("unexpected non-settings error type: %T %v", err, err)
			}
			if se.Code != "invalid_config" {
				t.Fatalf("unexpected error code %q for input %q: %v", se.Code, string(raw), se)
			}
			return
		}
		// Successful edit must always pass post-edit verification and be idempotent on repeat.
		if !out.Changed {
			if !bytes.Equal(out.After, raw) {
				t.Fatalf("Changed=false altered bytes")
			}
			return
		}
		again, err := editTopLevelTOML(out.After, true, "fuzz.toml", desc, unset, vals[idx])
		if err != nil {
			t.Fatalf("second edit failed on %q -> %q: %v", string(raw), string(out.After), err)
		}
		if again.Changed {
			t.Fatalf("second edit not idempotent: %q -> %q -> %q", string(raw), string(out.After), string(again.After))
		}
	})
}

func TestEditTopLevelTOMLLangReplaceRepairAndInsertBeforeTable(t *testing.T) {
	t.Parallel()

	desc, ok := LookupDescriptor("lang")
	if !ok {
		t.Fatal("missing lang descriptor")
	}

	// Insert before first table preserving BOM + CRLF.
	raw := []byte("\xef\xbb\xbf# top\r\ncolor = \"auto\"\r\n\r\n[future]\r\nflag = true\r\n")
	out, err := editTopLevelTOML(raw, true, "config.toml", desc, false, LangZHCN)
	if err != nil || !out.Changed || out.Old != nil {
		t.Fatalf("insert lang = (%+v, %v)", out, err)
	}
	wantInsert := "\xef\xbb\xbf# top\r\ncolor = \"auto\"\r\nlang = \"zh-CN\"\r\n\r\n[future]\r\nflag = true\r\n"
	if string(out.After) != wantInsert {
		t.Fatalf("insert mismatch:\ngot:  %q\nwant: %q", string(out.After), wantInsert)
	}

	// Repair invalid lang = "fr" losslessly, preserving Old="fr" and comments.
	badRaw := []byte("  lang = \"fr\"  # bad value\n")
	repaired, err := editTopLevelTOML(badRaw, true, "config.toml", desc, false, LangAuto)
	if err != nil || !repaired.Changed || repaired.Old != "fr" {
		t.Fatalf("repair lang = (%+v, %v)", repaired, err)
	}
	if string(repaired.After) != "  lang = \"auto\"  # bad value\n" {
		t.Fatalf("repaired mismatch: %q", string(repaired.After))
	}
}

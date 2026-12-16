package settings

import "testing"

func TestLangParseModeAndFlag(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw  string
		want LangMode
	}{
		{"auto", LangAuto},
		{"AUTO", LangAuto},
		{"Auto", LangAuto},
		{"en", LangEN},
		{"EN", LangEN},
		{"en-US", LangEN},
		{"en_US", LangEN},
		{"en_US.UTF-8", LangEN},
		{"en-GB", LangEN},
		{"en_GB.utf8", LangEN},
		{"zh-CN", LangZHCN},
		{"zh-cn", LangZHCN},
		{"zh", LangZHCN},
		{"ZH", LangZHCN},
		{"zh_CN", LangZHCN},
		{"zh_CN.UTF-8", LangZHCN},
		{"zh_CN.UTF-8@euro", LangZHCN},
		{"zh-SG", LangZHCN},
		{"zh_SG", LangZHCN},
		{"zh-Hans", LangZHCN},
		{"zh-hans", LangZHCN},
		{"zh-Hans-CN", LangZHCN},
		{"zh_Hans_CN", LangZHCN},
		{"zh-Hans-SG", LangZHCN},
	}
	for _, tc := range valid {
		got, ok := ParseLangMode(tc.raw)
		if !ok || got != tc.want {
			t.Errorf("ParseLangMode(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		" zh-CN",
		"zh-CN ",
		"en\n",
		"fr",
		"fr_FR.UTF-8",
		"ja",
		"de-DE",
		"zh-TW",
		"zh_TW.UTF-8",
		"zh-HK",
		"zh-Hant",
		"C",
		"POSIX",
		"en-",
		"en.",
		"en@",
		"zh--cn",
		"zh-Hans-",
		"auto.UTF-8",
		"auto@foo",
		"english",
		"chinese",
		"123",
	}
	for _, raw := range invalid {
		if got, ok := ParseLangMode(raw); ok {
			t.Errorf("ParseLangMode(%q) = (%q, true), want invalid", raw, got)
		}
	}

	// ParseLangFlag remains strict ("en" and "zh-CN" only).
	if got, ok := ParseLangFlag("en"); !ok || got != LangEN {
		t.Fatalf("ParseLangFlag(en) = (%q, %v)", got, ok)
	}
	if got, ok := ParseLangFlag("zh-CN"); !ok || got != LangZHCN {
		t.Fatalf("ParseLangFlag(zh-CN) = (%q, %v)", got, ok)
	}
	for _, raw := range []string{"", "auto", "zh", "zh_CN", "zh-Hans", "EN", "fr"} {
		if got, ok := ParseLangFlag(raw); ok {
			t.Errorf("ParseLangFlag(%q) = (%q, true), want invalid", raw, got)
		}
	}
}

func TestLangEffectivePrecedence(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		setting LangMode
		env     map[string]string
		want    LangMode
	}{
		{
			name:    "explicit_zh_overrides_en_locale",
			setting: LangZHCN,
			env:     map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"},
			want:    LangZHCN,
		},
		{
			name:    "explicit_en_overrides_zh_locale",
			setting: LangEN,
			env:     map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"},
			want:    LangEN,
		},
		{
			name:    "auto_uses_lc_all_first",
			setting: LangAuto,
			env:     map[string]string{"LC_ALL": "en_US.UTF-8", "LC_MESSAGES": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"},
			want:    LangEN,
		},
		{
			name:    "auto_uses_lc_all_zh",
			setting: LangAuto,
			env:     map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"},
			want:    LangZHCN,
		},
		{
			name:    "auto_uses_lc_messages_when_lc_all_empty",
			setting: LangAuto,
			env:     map[string]string{"LC_ALL": "", "LC_MESSAGES": "zh_SG.UTF-8", "LANG": "en_US.UTF-8"},
			want:    LangZHCN,
		},
		{
			name:    "auto_uses_lang_when_lc_empty",
			setting: LangAuto,
			env:     map[string]string{"LC_ALL": "", "LC_MESSAGES": "", "LANG": "zh_Hans_CN.UTF-8"},
			want:    LangZHCN,
		},
		{
			name:    "auto_defaults_en_on_empty_or_other_locale",
			setting: LangAuto,
			env:     map[string]string{"LANG": "fr_FR.UTF-8"},
			want:    LangEN,
		},
		{
			name:    "empty_setting_behaves_like_auto",
			setting: "",
			env:     map[string]string{"LANG": "zh_CN.UTF-8"},
			want:    LangZHCN,
		},
		{
			name:    "all_empty_defaults_en",
			setting: LangAuto,
			env:     nil,
			want:    LangEN,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EffectiveLang(tc.setting, envMap(tc.env))
			if got != tc.want {
				t.Fatalf("EffectiveLang(%q, %v) = %q, want %q", tc.setting, tc.env, got, tc.want)
			}
		})
	}
}

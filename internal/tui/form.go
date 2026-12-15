package tui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/charmbracelet/huh"
)

type draft struct{ alias, address, user, port string }

func (d draft) preview() string {
	lines := []string{"Host " + d.alias, "    HostName " + d.address}
	if d.user != "" {
		lines = append(lines, "    User "+d.user)
	}
	if d.port != "" {
		lines = append(lines, "    Port "+d.port)
	}
	return strings.Join(lines, "\n")
}

type localize func(string, string) string

func validateField(field, value string, l localize) error {
	invalid := strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("#\"'\\", r)
	}) >= 0
	switch field {
	case "Host":
		invalid = invalid || value == "" || strings.ContainsAny(value, "!*?")
	case "HostName":
		invalid = invalid || value == ""
	case "Port":
		if value != "" {
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil || port == 0 {
				return errors.New(l("Port must be 1–65535", "Port 必须为 1–65535"))
			}
		}
	}
	if invalid {
		return fmt.Errorf("%s: %s", field, l("invalid field value", "字段值无效"))
	}
	return nil
}
func (d *draft) form(l localize) *huh.Form {
	field := func(key, title string, dest *string) *huh.Input {
		return huh.NewInput().Key(key).Title(title).Value(dest).Validate(func(s string) error { return validateField(key, s, l) })
	}
	return huh.NewForm(
		huh.NewGroup(field("Host", l("Host alias", "主机别名"), &d.alias), field("HostName", "HostName", &d.address)),
		huh.NewGroup(field("User", l("User (optional)", "User（可选）"), &d.user), field("Port", l("Port (optional)", "Port（可选）"), &d.port)),
	).WithTheme(huh.ThemeBase()).WithShowHelp(false)
}

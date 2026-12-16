package templates

import (
	"runtime"
	"slices"
	"sort"
	"strings"
)

// BuiltinMultiplex is the name of the built-in read-only OpenSSH connection
// multiplexing template.
const BuiltinMultiplex = "multiplex"

// BuiltinDef describes a read-only template shipped inside sshc.
type BuiltinDef struct {
	Name          string
	Options       []Option
	UnsupportedOS []string
}

var builtinDefs = map[string]BuiltinDef{
	BuiltinMultiplex: {
		Name: BuiltinMultiplex,
		Options: []Option{
			{Key: "ControlMaster", Value: "auto"},
			{Key: "ControlPath", Value: "~/.ssh/cm-%C"},
			{Key: "ControlPersist", Value: "10m"},
		},
		UnsupportedOS: []string{"windows"},
	},
}

// IsBuiltin reports whether name refers to a built-in read-only template.
func IsBuiltin(name string) bool {
	_, ok := builtinDefs[name]
	return ok
}

// LookupBuiltin returns a defensive copy of the named built-in template.
func LookupBuiltin(name string) (Template, bool) {
	def, ok := builtinDefs[name]
	if !ok {
		return Template{}, false
	}
	opts := cloneOptions(def.Options)
	return Template{
		Name:        def.Name,
		Builtin:     true,
		OptionCount: len(opts),
		Options:     opts,
	}, true
}

// Builtins returns defensive copies of all built-in templates sorted ascending by name.
func Builtins() []Template {
	names := make([]string, 0, len(builtinDefs))
	for name := range builtinDefs {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]Template, 0, len(names))
	for _, name := range names {
		tpl, _ := LookupBuiltin(name)
		out = append(out, tpl)
	}
	return out
}

// CheckPlatformSupport verifies whether applying the named template is supported on
// targetOS (defaults to runtime.GOOS when empty). User-saved templates are not
// platform-restricted. Unsupported built-in templates return unsupported_platform.
func CheckPlatformSupport(name, targetOS string) error {
	def, ok := builtinDefs[name]
	if !ok || len(def.UnsupportedOS) == 0 {
		return nil
	}
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	osLower := strings.ToLower(targetOS)
	if slices.Contains(def.UnsupportedOS, osLower) {
		return &Error{Code: "unsupported_platform", Detail: name}
	}
	return nil
}

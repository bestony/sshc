package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
)

//go:embed embedded/v1.json
var embeddedV1 []byte

var (
	v1ByCommand map[string][]byte
	v1Names     []string
)

func init() {
	// Normalize CRLF in case a Windows Git checkout converted embedded JSON line endings.
	embeddedV1 = bytes.ReplaceAll(embeddedV1, []byte("\r\n"), []byte("\n"))
	rawMap := make(map[string]json.RawMessage)
	if err := json.Unmarshal(embeddedV1, &rawMap); err != nil {
		panic(fmt.Sprintf("schema: invalid embedded v1.json: %v", err))
	}
	v1ByCommand = make(map[string][]byte, len(rawMap))
	v1Names = make([]string, 0, len(rawMap))
	for name, raw := range rawMap {
		var indented bytes.Buffer
		if err := json.Indent(&indented, raw, "", "  "); err != nil {
			panic(fmt.Sprintf("schema: indent embedded schema for %q: %v", name, err))
		}
		indented.WriteByte('\n')
		v1ByCommand[name] = indented.Bytes()
		v1Names = append(v1Names, name)
	}
	sort.Strings(v1Names)
}

// SupportedVersion reports whether ver is a supported --schema value.
func SupportedVersion(ver string) bool {
	return ver == VersionV1
}

// All returns the embedded all-commands JSON Schema mapping for ver (LF-terminated).
func All(ver string) ([]byte, error) {
	if !SupportedVersion(ver) {
		return nil, fmt.Errorf("unsupported schema version %q", ver)
	}
	out := make([]byte, len(embeddedV1))
	copy(out, embeddedV1)
	return out, nil
}

// Get returns the embedded JSON Schema Draft 2020-12 document for one command (LF-terminated).
func Get(ver, command string) ([]byte, bool, error) {
	if !SupportedVersion(ver) {
		return nil, false, fmt.Errorf("unsupported schema version %q", ver)
	}
	raw, ok := v1ByCommand[command]
	if !ok {
		return nil, false, nil
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, true, nil
}

// Names returns a sorted copy of all command names that have schemas in ver.
func Names(ver string) ([]string, error) {
	if !SupportedVersion(ver) {
		return nil, fmt.Errorf("unsupported schema version %q", ver)
	}
	out := make([]string, len(v1Names))
	copy(out, v1Names)
	return out, nil
}

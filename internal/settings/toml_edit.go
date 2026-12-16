package settings

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

type topLevelEntry struct {
	Key       string
	IsDotted  bool
	StmtStart int
	StmtEnd   int
	ValStart  int
	ValEnd    int
}

type topLevelScan struct {
	Entries          []topLevelEntry
	FirstTableOffset int // -1 if no [table] or [[array]] header exists
	LastTopKVEnd     int // -1 if no top-level key-value entry precedes FirstTableOffset
}

type tomlEditOutcome struct {
	Old     any
	After   []byte
	Changed bool
}

// editTopLevelTOML losslessly sets or unsets a single top-level key in a TOML document.
// When existed is false (empty/missing file), raw may be nil.
func editTopLevelTOML(
	raw []byte,
	existed bool,
	path string,
	desc KeyDescriptor,
	unset bool,
	newVal any,
) (tomlEditOutcome, error) {
	if !existed {
		if unset {
			return tomlEditOutcome{Old: nil, After: nil, Changed: false}, nil
		}
		line := desc.Key + " = " + desc.FormatTOML(newVal) + "\n"
		after := []byte(line)
		if err := verifyEditedTOML(after, desc, false, newVal); err != nil {
			return tomlEditOutcome{}, err
		}
		return tomlEditOutcome{Old: nil, After: after, Changed: true}, nil
	}

	body := bytes.TrimPrefix(raw, utf8BOM)
	var rawMap map[string]any
	if _, err := toml.Decode(string(body), &rawMap); err != nil {
		return tomlEditOutcome{}, &Error{
			Code:   "invalid_config",
			Path:   path,
			Line:   extractTOMLErrorLine(err),
			Detail: err.Error(),
			Err:    err,
		}
	}

	rawOld, hasKey := rawMap[desc.Key]
	var oldVal any
	if hasKey {
		if parsed, _, _, ok := desc.ParseTOML(rawOld); ok {
			oldVal = parsed
		} else {
			oldVal = rawOld
		}
	}

	scan, err := scanTopLevelTOML(raw)
	if err != nil {
		return tomlEditOutcome{}, &Error{
			Code:   "invalid_config",
			Path:   path,
			Key:    desc.Key,
			Detail: err.Error(),
			Err:    err,
		}
	}

	// Find exact single-segment top-level assignment for desc.Key.
	var match *topLevelEntry
	for i := range scan.Entries {
		e := &scan.Entries[i]
		if e.Key == desc.Key && !e.IsDotted {
			match = e
			break
		}
	}

	// If TOML decoded desc.Key (e.g. from [color] table or color.mode = ... dotted key),
	// we cannot safely edit it as a single top-level line without breaking TOML validity.
	if hasKey && match == nil {
		return tomlEditOutcome{}, &Error{
			Code:   "invalid_config",
			Path:   path,
			Key:    desc.Key,
			Detail: fmt.Sprintf("setting %q is defined as a TOML table or dotted key and cannot be edited losslessly", desc.Key),
		}
	}

	if unset {
		if !hasKey {
			return tomlEditOutcome{Old: nil, After: bytes.Clone(raw), Changed: false}, nil
		}
		after := make([]byte, 0, len(raw)-(match.StmtEnd-match.StmtStart))
		after = append(after, raw[:match.StmtStart]...)
		after = append(after, raw[match.StmtEnd:]...)
		if err := verifyEditedTOML(after, desc, true, nil); err != nil {
			return tomlEditOutcome{}, err
		}
		return tomlEditOutcome{Old: oldVal, After: after, Changed: true}, nil
	}

	// Set operation: idempotent if already present with semantically equal valid value.
	if hasKey {
		if parsed, _, _, ok := desc.ParseTOML(rawOld); ok && parsed == newVal {
			return tomlEditOutcome{Old: oldVal, After: bytes.Clone(raw), Changed: false}, nil
		}
		formatted := desc.FormatTOML(newVal)
		after := make([]byte, 0, len(raw)-(match.ValEnd-match.ValStart)+len(formatted))
		after = append(after, raw[:match.ValStart]...)
		after = append(after, formatted...)
		after = append(after, raw[match.ValEnd:]...)
		if err := verifyEditedTOML(after, desc, false, newVal); err != nil {
			return tomlEditOutcome{}, err
		}
		return tomlEditOutcome{Old: oldVal, After: after, Changed: true}, nil
	}

	// Key does not exist: insert as top-level key before the first table (or at EOF if no tables).
	eol := detectTOMLEOL(raw)
	newLine := desc.Key + " = " + desc.FormatTOML(newVal) + eol
	insertAt, needLeadingEOL := computeTopLevelInsertPos(raw, scan)

	extra := len(newLine)
	if needLeadingEOL {
		extra += len(eol)
	}
	after := make([]byte, 0, len(raw)+extra)
	after = append(after, raw[:insertAt]...)
	if needLeadingEOL {
		after = append(after, eol...)
	}
	after = append(after, newLine...)
	after = append(after, raw[insertAt:]...)

	if err := verifyEditedTOML(after, desc, false, newVal); err != nil {
		return tomlEditOutcome{}, err
	}
	return tomlEditOutcome{Old: nil, After: after, Changed: true}, nil
}

func verifyEditedTOML(after []byte, desc KeyDescriptor, unset bool, wantVal any) error {
	body := bytes.TrimPrefix(after, utf8BOM)
	var check map[string]any
	if _, err := toml.Decode(string(body), &check); err != nil {
		return &Error{
			Code:   "write_failed",
			Key:    desc.Key,
			Detail: fmt.Sprintf("post-edit TOML verification failed: %v", err),
			Err:    err,
		}
	}
	rawVal, exists := check[desc.Key]
	if unset {
		if exists {
			return &Error{
				Code:   "write_failed",
				Key:    desc.Key,
				Detail: fmt.Sprintf("post-edit verification failed: key %q still present after unset", desc.Key),
			}
		}
		return nil
	}
	if !exists {
		return &Error{
			Code:   "write_failed",
			Key:    desc.Key,
			Detail: fmt.Sprintf("post-edit verification failed: key %q missing after set", desc.Key),
		}
	}
	parsed, _, _, ok := desc.ParseTOML(rawVal)
	if !ok || parsed != wantVal {
		return &Error{
			Code:   "write_failed",
			Key:    desc.Key,
			Detail: fmt.Sprintf("post-edit verification failed: key %q resolved to %v, want %v", desc.Key, rawVal, wantVal),
		}
	}
	return nil
}

func detectTOMLEOL(raw []byte) string {
	if idx := bytes.IndexByte(raw, '\n'); idx > 0 && raw[idx-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

func computeTopLevelInsertPos(raw []byte, scan topLevelScan) (insertAt int, needLeadingEOL bool) {
	bomLen := 0
	if bytes.HasPrefix(raw, utf8BOM) {
		bomLen = len(utf8BOM)
	}
	if len(raw) == bomLen {
		return len(raw), false
	}

	if scan.FirstTableOffset >= 0 {
		if scan.LastTopKVEnd >= 0 {
			pos := scan.LastTopKVEnd
			needEOL := pos > bomLen && raw[pos-1] != '\n' && raw[pos-1] != '\r'
			return pos, needEOL
		}
		// No top-level key-value entries before the first table header.
		// Walk backward over pure blank lines right above the first table header so
		// blank separators stay attached to the table.
		pos := scan.FirstTableOffset
		for pos > bomLen {
			prevStart := prevLineStart(raw, bomLen, pos)
			if isBlankLineBytes(raw[prevStart:pos]) {
				pos = prevStart
				continue
			}
			break
		}
		needEOL := pos > bomLen && raw[pos-1] != '\n' && raw[pos-1] != '\r'
		return pos, needEOL
	}

	// No tables in file: append at EOF.
	pos := len(raw)
	needEOL := pos > bomLen && raw[pos-1] != '\n' && raw[pos-1] != '\r'
	return pos, needEOL
}

func prevLineStart(raw []byte, floor, end int) int {
	if end <= floor {
		return floor
	}
	i := end
	if i > floor && raw[i-1] == '\n' {
		i--
	}
	if i > floor && raw[i-1] == '\r' {
		i--
	}
	for i > floor && raw[i-1] != '\n' && raw[i-1] != '\r' {
		i--
	}
	return i
}

func isBlankLineBytes(line []byte) bool {
	for _, b := range line {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return false
		}
	}
	return true
}

func scanTopLevelTOML(src []byte) (topLevelScan, error) {
	res := topLevelScan{
		FirstTableOffset: -1,
		LastTopKVEnd:     -1,
	}

	i := 0
	if bytes.HasPrefix(src, utf8BOM) {
		i = len(utf8BOM)
	}
	n := len(src)

	for i < n {
		stmtStart := i
		i = skipHorizWS(src, i)
		if i >= n {
			break
		}
		switch src[i] {
		case '\n', '\r':
			i = consumeEOL(src, i)
			continue
		case '#':
			i = skipToAfterEOL(src, i)
			continue
		case '[':
			res.FirstTableOffset = stmtStart
			return res, nil
		}

		// Parse key (possibly dotted).
		firstKey, next, err := scanTOMLKeySegment(src, i)
		if err != nil {
			return res, err
		}
		i = skipHorizWS(src, next)
		isDotted := false
		for i < n && src[i] == '.' {
			isDotted = true
			i = skipHorizWS(src, i+1)
			_, next, err = scanTOMLKeySegment(src, i)
			if err != nil {
				return res, err
			}
			i = skipHorizWS(src, next)
		}
		if i >= n || src[i] != '=' {
			return res, fmt.Errorf("expected '=' after key %q at byte %d", firstKey, i)
		}
		i = skipHorizWS(src, i+1)
		if i >= n {
			return res, fmt.Errorf("missing value for key %q", firstKey)
		}
		valStart := i
		valEnd, err := scanTOMLValue(src, valStart)
		if err != nil {
			return res, err
		}
		stmtEnd := skipToAfterEOL(src, valEnd)
		res.Entries = append(res.Entries, topLevelEntry{
			Key:       firstKey,
			IsDotted:  isDotted,
			StmtStart: stmtStart,
			StmtEnd:   stmtEnd,
			ValStart:  valStart,
			ValEnd:    valEnd,
		})
		res.LastTopKVEnd = stmtEnd
		i = stmtEnd
	}

	return res, nil
}

func skipHorizWS(src []byte, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return i
}

func consumeEOL(src []byte, i int) int {
	if i < len(src) && src[i] == '\r' {
		i++
		if i < len(src) && src[i] == '\n' {
			i++
		}
		return i
	}
	if i < len(src) && src[i] == '\n' {
		i++
	}
	return i
}

func skipToAfterEOL(src []byte, i int) int {
	for i < len(src) && src[i] != '\n' && src[i] != '\r' {
		i++
	}
	return consumeEOL(src, i)
}

func scanTOMLKeySegment(src []byte, i int) (string, int, error) {
	if i >= len(src) {
		return "", i, errors.New("unexpected EOF in TOML key")
	}
	switch src[i] {
	case '"':
		end, err := scanBasicString(src, i)
		if err != nil {
			return "", i, err
		}
		decoded, err := decodeBasicString(src[i+1 : end-1])
		if err != nil {
			return "", i, err
		}
		return decoded, end, nil
	case '\'':
		end, err := scanLiteralString(src, i)
		if err != nil {
			return "", i, err
		}
		return string(src[i+1 : end-1]), end, nil
	default:
		start := i
		for i < len(src) && isTOMLBareKeyChar(src[i]) {
			i++
		}
		if i == start {
			return "", i, fmt.Errorf("invalid TOML key character %q at byte %d", src[i], i)
		}
		return string(src[start:i]), i, nil
	}
}

func isTOMLBareKeyChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func scanTOMLValue(src []byte, i int) (int, error) {
	if i >= len(src) {
		return i, errors.New("unexpected EOF in TOML value")
	}
	switch src[i] {
	case '"':
		if i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
			return scanMultilineBasicString(src, i)
		}
		return scanBasicString(src, i)
	case '\'':
		if i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
			return scanMultilineLiteralString(src, i)
		}
		return scanLiteralString(src, i)
	case '[':
		return scanDelimitedTOML(src, i, '[', ']')
	case '{':
		return scanDelimitedTOML(src, i, '{', '}')
	default:
		end := i
		for end < len(src) && src[end] != '#' && src[end] != '\n' && src[end] != '\r' {
			end++
		}
		for end > i && (src[end-1] == ' ' || src[end-1] == '\t') {
			end--
		}
		return end, nil
	}
}

func scanBasicString(src []byte, i int) (int, error) {
	i++ // opening "
	for i < len(src) {
		switch src[i] {
		case '\\':
			if i+1 < len(src) {
				i += 2
			} else {
				i++
			}
		case '"':
			return i + 1, nil
		case '\n', '\r':
			return i, errors.New("unterminated basic string")
		default:
			i++
		}
	}
	return i, errors.New("unterminated basic string")
}

func scanLiteralString(src []byte, i int) (int, error) {
	i++ // opening '
	for i < len(src) {
		switch src[i] {
		case '\'':
			return i + 1, nil
		case '\n', '\r':
			return i, errors.New("unterminated literal string")
		default:
			i++
		}
	}
	return i, errors.New("unterminated literal string")
}

func scanMultilineBasicString(src []byte, i int) (int, error) {
	i += 3 // opening """
	for i < len(src) {
		if src[i] == '\\' {
			if i+1 < len(src) {
				i += 2
			} else {
				i++
			}
			continue
		}
		if src[i] == '"' && i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
			i += 3
			// TOML 1.0 permits up to 2 extra quotes immediately before closing """.
			extra := 0
			for i < len(src) && src[i] == '"' && extra < 2 {
				i++
				extra++
			}
			return i, nil
		}
		i++
	}
	return i, errors.New("unterminated multiline basic string")
}

func scanMultilineLiteralString(src []byte, i int) (int, error) {
	i += 3 // opening '''
	for i < len(src) {
		if src[i] == '\'' && i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
			i += 3
			extra := 0
			for i < len(src) && src[i] == '\'' && extra < 2 {
				i++
				extra++
			}
			return i, nil
		}
		i++
	}
	return i, errors.New("unterminated multiline literal string")
}

func scanDelimitedTOML(src []byte, i int, openCh, closeCh byte) (int, error) {
	depth := 1
	i++
	for i < len(src) && depth > 0 {
		switch src[i] {
		case '"':
			var err error
			if i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
				i, err = scanMultilineBasicString(src, i)
			} else {
				i, err = scanBasicString(src, i)
			}
			if err != nil {
				return i, err
			}
		case '\'':
			var err error
			if i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
				i, err = scanMultilineLiteralString(src, i)
			} else {
				i, err = scanLiteralString(src, i)
			}
			if err != nil {
				return i, err
			}
		case '#':
			i = skipToAfterEOL(src, i)
		case openCh:
			depth++
			i++
		case closeCh:
			depth--
			i++
		default:
			i++
		}
	}
	if depth != 0 {
		return i, fmt.Errorf("unterminated %c...%c value", openCh, closeCh)
	}
	return i, nil
}

func decodeBasicString(raw []byte) (string, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 >= len(raw) {
			return "", errors.New("dangling escape in basic string")
		}
		i++
		switch raw[i] {
		case 'b':
			b.WriteByte('\b')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case '"':
			b.WriteByte('"')
			i++
		case '\\':
			b.WriteByte('\\')
			i++
		case 'u':
			if i+5 > len(raw) {
				return "", errors.New("invalid \\u escape")
			}
			v, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", errors.New("invalid \\u escape")
			}
			b.WriteRune(rune(v))
			i += 5
		case 'U':
			if i+9 > len(raw) {
				return "", errors.New("invalid \\U escape")
			}
			v, err := strconv.ParseUint(string(raw[i+1:i+9]), 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", errors.New("invalid \\U escape")
			}
			b.WriteRune(rune(v))
			i += 9
		default:
			return "", fmt.Errorf("unsupported escape \\%c", raw[i])
		}
	}
	return b.String(), nil
}

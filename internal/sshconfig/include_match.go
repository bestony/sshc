package sshconfig

import (
	"path"
	"runtime"
	"strings"
)

// HasGlobMeta reports whether p contains any OpenSSH/POSIX glob metacharacter ('*', '?', '[').
func HasGlobMeta(p string) bool {
	return hasGlobMeta(p)
}

// AllowGlobDotMatch enforces OpenSSH/POSIX glob(3) leading-dot semantics: wildcards
// do not match a path segment starting with '.' unless the pattern segment explicitly starts with '.'.
func AllowGlobDotMatch(pattern, candidate, targetOS string) bool {
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	return allowGlobDotMatch(pattern, candidate, targetOS)
}

// StaticIncludePrefix splits a cleaned/resolved Include pattern into its longest leading
// static path prefix containing no glob metacharacters and the remaining relative glob suffix.
// For literal patterns without glob metacharacters, rest is empty.
func StaticIncludePrefix(resolvedPattern, targetOS string) (prefix, rest string) {
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	cleaned := cleanForOS(targetOS, resolvedPattern)
	if !hasGlobMeta(cleaned) {
		return cleaned, ""
	}
	root, segs := splitRootAndSegments(cleaned, targetOS)
	splitAt := len(segs)
	for i, seg := range segs {
		if hasGlobMeta(seg) {
			splitAt = i
			break
		}
	}
	prefix = rebuildRootAndSegments(root, segs[:splitAt], targetOS)
	if splitAt < len(segs) {
		sep := "/"
		if targetOS == "windows" {
			sep = `\`
		}
		rest = strings.Join(segs[splitAt:], sep)
	}
	return prefix, rest
}

// MatchIncludePattern reports whether candidatePath matches resolvedPattern according to
// OpenSSH Include / POSIX glob(3) semantics:
//   - single-segment '*', '?', '[...]' matching (no '**' cross-directory glob),
//   - leading '.' in a path segment is not matched by wildcards unless the pattern segment starts with '.',
//   - Windows path separators ('/' and '\') and ASCII case-insensitivity are normalized when targetOS == "windows".
func MatchIncludePattern(resolvedPattern, candidatePath, targetOS string) (bool, error) {
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if resolvedPattern == "" || candidatePath == "" {
		return false, nil
	}
	patClean := cleanForOS(targetOS, resolvedPattern)
	candClean := cleanForOS(targetOS, candidatePath)

	patRoot, patSegs := splitRootAndSegments(patClean, targetOS)
	candRoot, candSegs := splitRootAndSegments(candClean, targetOS)

	if !sameRoot(patRoot, candRoot, targetOS) {
		return false, nil
	}
	if len(patSegs) != len(candSegs) {
		return false, nil
	}
	for i := range patSegs {
		ps := patSegs[i]
		cs := candSegs[i]
		if !hasGlobMeta(ps) {
			if targetOS == "windows" {
				if !strings.EqualFold(ps, cs) {
					return false, nil
				}
			} else if ps != cs {
				return false, nil
			}
			continue
		}
		if strings.HasPrefix(cs, ".") && cs != "." && cs != ".." && !strings.HasPrefix(ps, ".") {
			return false, nil
		}
		matchPat, matchCand := ps, cs
		if targetOS == "windows" {
			matchPat = strings.ToLower(matchPat)
			matchCand = strings.ToLower(matchCand)
		}
		ok, err := path.Match(matchPat, matchCand)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// MatchIncludePatternCanonical matches candidatePath against resolvedPattern, also trying
// symlink-canonicalized static prefixes via resolve (e.g., safewrite.Canonical) so symlinked
// directories or platform roots such as /var -> /private/var match consistently without
// weakening leading-dot glob protection.
func MatchIncludePatternCanonical(
	resolvedPattern, candidatePath, targetOS string,
	resolve func(string) (string, error),
) (bool, error) {
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	ok, err := MatchIncludePattern(resolvedPattern, candidatePath, targetOS)
	if err != nil || ok || resolve == nil {
		return ok, err
	}

	canonCand := candidatePath
	if resolved, rerr := resolve(candidatePath); rerr == nil && resolved != "" {
		canonCand = resolved
	}

	prefix, rest := StaticIncludePrefix(resolvedPattern, targetOS)
	canonPat := resolvedPattern
	if prefix != "" {
		if resolvedPrefix, rerr := resolve(prefix); rerr == nil && resolvedPrefix != "" {
			if rest == "" {
				canonPat = resolvedPrefix
			} else {
				canonPat = joinForOS(targetOS, resolvedPrefix, rest)
			}
		}
	}

	for _, pair := range [][2]string{
		{canonPat, canonCand},
		{canonPat, candidatePath},
		{resolvedPattern, canonCand},
	} {
		if pair[0] == resolvedPattern && pair[1] == candidatePath {
			continue
		}
		ok, err = MatchIncludePattern(pair[0], pair[1], targetOS)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func splitRootAndSegments(cleaned, targetOS string) (root string, segs []string) {
	if targetOS == "windows" {
		norm := strings.ReplaceAll(cleaned, `\`, `/`)
		switch {
		case strings.HasPrefix(norm, "//"):
			rest := strings.TrimPrefix(norm, "//")
			parts := strings.Split(rest, "/")
			if len(parts) >= 2 {
				root = "//" + parts[0] + "/" + parts[1]
				for _, s := range parts[2:] {
					if s != "" {
						segs = append(segs, s)
					}
				}
				return root, segs
			}
			root = "//"
			for _, s := range parts {
				if s != "" {
					segs = append(segs, s)
				}
			}
			return root, segs
		case len(norm) >= 2 && isASCIIAlpha(norm[0]) && norm[1] == ':':
			if len(norm) >= 3 && norm[2] == '/' {
				root = norm[:3]
				norm = norm[3:]
			} else {
				root = norm[:2]
				norm = norm[2:]
			}
		case strings.HasPrefix(norm, "/"):
			root = "/"
			norm = norm[1:]
		}
		for _, s := range strings.Split(norm, "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
		return root, segs
	}

	if strings.HasPrefix(cleaned, "/") {
		root = "/"
		cleaned = strings.TrimPrefix(cleaned, "/")
	}
	for _, s := range strings.Split(cleaned, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return root, segs
}

func rebuildRootAndSegments(root string, segs []string, targetOS string) string {
	if targetOS == "windows" {
		joined := strings.Join(segs, "/")
		switch {
		case strings.HasPrefix(root, "//"):
			if joined == "" {
				return strings.ReplaceAll(root, "/", `\`)
			}
			return strings.ReplaceAll(root+"/"+joined, "/", `\`)
		case root != "":
			if joined == "" {
				return strings.ReplaceAll(root, "/", `\`)
			}
			if strings.HasSuffix(root, "/") {
				return strings.ReplaceAll(root+joined, "/", `\`)
			}
			return strings.ReplaceAll(root+"/"+joined, "/", `\`)
		default:
			return strings.ReplaceAll(joined, "/", `\`)
		}
	}
	if root == "/" {
		return "/" + strings.Join(segs, "/")
	}
	return strings.Join(segs, "/")
}

func sameRoot(a, b, targetOS string) bool {
	if targetOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

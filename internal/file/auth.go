package file

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tun/internal/wire"
)

// Rule authorises a path prefix with a mode and optional source instances.
type Rule struct {
	Prefix string
	Write  bool
	From   []string
	Spec   string
}

// String renders the rule.
func (r Rule) String() string {
	mode := "ro"
	if r.Write {
		mode = "rw"
	}
	s := r.Prefix + ":" + mode
	if len(r.From) > 0 {
		s += " from " + strings.Join(r.From, ",")
	}
	return s
}

// Allows reports whether the rule authorises a path for a mode and source.
func (r Rule) Allows(path string, needWrite bool, source string) bool {
	if needWrite && !r.Write {
		return false
	}
	if !PrefixMatch(r.Prefix, path) {
		return false
	}
	if len(r.From) == 0 {
		return true
	}
	for _, f := range r.From {
		if f == source {
			return true
		}
	}
	return false
}

// ParseRule parses "/srv/backup:rw", "/srv/pub:ro" and the inline source form
// "/srv/backup:rw@client-a+client-b".
func ParseRule(spec string, from []string) (Rule, error) {
	rule := Rule{Spec: spec, From: append([]string(nil), from...)}
	body := spec
	if at := strings.LastIndex(body, "@"); at >= 0 {
		names := strings.Split(body[at+1:], "+")
		for _, n := range names {
			if !wire.ValidName(n) {
				return rule, fmt.Errorf("invalid source instance name %q", n)
			}
		}
		if len(rule.From) > 0 {
			return rule, fmt.Errorf("rule has both inline and flag sources")
		}
		rule.From = names
		body = body[:at]
	}
	idx := strings.LastIndex(body, ":")
	if idx <= 0 {
		// No mode: default to read only.
		rule.Prefix = cleanPrefix(body)
		rule.Spec = rule.Prefix + ":ro"
		return rule, validateRule(rule)
	}
	prefix := body[:idx]
	mode := body[idx+1:]
	switch mode {
	case "ro":
		rule.Write = false
	case "rw":
		rule.Write = true
	default:
		return rule, fmt.Errorf("mode must be ro or rw, got %q", mode)
	}
	rule.Prefix = cleanPrefix(prefix)
	rule.Spec = rule.Prefix + ":" + mode
	return rule, validateRule(rule)
}

func validateRule(r Rule) error {
	if r.Prefix == "" || !filepath.IsAbs(r.Prefix) {
		return fmt.Errorf("prefix must be an absolute path")
	}
	if strings.ContainsRune(r.Prefix, 0) {
		return fmt.Errorf("prefix must not contain NUL")
	}
	for _, f := range r.From {
		if !wire.ValidName(f) {
			return fmt.Errorf("invalid source instance name %q", f)
		}
	}
	return nil
}

func cleanPrefix(p string) string {
	p = filepath.Clean(p)
	if p == "." {
		return ""
	}
	return p
}

// Policy holds both sides of the file authorisation surface.
type Policy struct {
	Exports []Rule
	Local   []Rule
}

// AuthorizeRemote checks the target side rules.
func (p *Policy) AuthorizeRemote(path string, needWrite bool, source string) bool {
	for _, r := range p.Exports {
		if r.Allows(path, needWrite, source) {
			return true
		}
	}
	return false
}

// AuthorizeLocal checks the local side rules.
func (p *Policy) AuthorizeLocal(path string, needWrite bool) bool {
	for _, r := range p.Local {
		if r.Allows(path, needWrite, "") {
			return true
		}
	}
	return false
}

// ValidatePath enforces the path syntax rules (05 §13.2).
func ValidatePath(p string) error {
	if p == "" {
		return wire.NewError(wire.CodeFilePathInvalid, "path must not be empty")
	}
	if len(p) > wire.MaxTransferPathLen {
		return wire.NewError(wire.CodeFilePathInvalid, "path exceeds %d bytes", wire.MaxTransferPathLen)
	}
	if strings.ContainsRune(p, 0) {
		return wire.NewError(wire.CodeFilePathInvalid, "path must not contain NUL")
	}
	if !filepath.IsAbs(p) {
		return wire.NewError(wire.CodeFilePathInvalid, "path must be absolute")
	}
	for _, comp := range strings.Split(filepath.ToSlash(p), "/") {
		if comp == ".." {
			return wire.NewError(wire.CodeFilePathInvalid, "path must not contain ..")
		}
	}
	return nil
}

// PrefixMatch compares a prefix and a path on component boundaries.
func PrefixMatch(prefix, path string) bool {
	prefix = filepath.Clean(prefix)
	path = filepath.Clean(path)
	if prefix == path {
		return true
	}
	if prefix == string(filepath.Separator) {
		return strings.HasPrefix(path, string(filepath.Separator))
	}
	return strings.HasPrefix(path, prefix+string(filepath.Separator))
}

// ResolveParent resolves symlinks in the parent directory so that a prefix
// check cannot be escaped through a symlinked directory.
func ResolveParent(path string) (string, error) {
	dir := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, filepath.Base(path)), nil
}

// ResolveFor resolves the path the rules must be re-checked against. A read
// resolves every component, so a symlinked file cannot reach outside its
// prefix; a write resolves only the parent, because the receiver refuses a
// symlinked final component.
func ResolveFor(path string, needWrite bool) (string, error) {
	if needWrite {
		return ResolveParent(path)
	}
	return filepath.EvalSymlinks(path)
}

// OpenNoFollow opens a path without following a final symlink.
func OpenNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|oNoFollow, perm)
}

// TempPaths returns the .tun-part and .idx paths of a final path.
func TempPaths(final string) (part, idx string) {
	return final + ".tun-part", final + ".tun-part.idx"
}

// CheckSpace verifies that the destination directory can hold the transfer.
func CheckSpace(dir string, remaining uint64) error {
	avail, err := availableBytes(dir)
	if err != nil {
		// Unknown free space must not block a transfer.
		return nil
	}
	need := uint64(float64(remaining)*1.01) + 64<<20
	if avail < need {
		return wire.NewError(wire.CodeFileNoSpace, "not enough free space in %s", dir)
	}
	return nil
}

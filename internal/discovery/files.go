// Package discovery reads a bounded, declarative subset of one SSH setup.
// It never executes OpenSSH, commands from config files, or an agent.
package discovery

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxItems  = 1024
	maxKey    = 32 << 10
	maxConfig = 512 << 10
)

// Source confines all discovery I/O to the selected SSH directory. External
// key references are names only until the user authorizes a particular file.
type Source struct{ root *os.Root }

func safeName(name string) bool {
	if name == "" || len(name) > 2048 || !utf8.ValidString(name) || strings.HasPrefix(name, "//") || strings.HasPrefix(name, "\\\\") ||
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return false
	}
	// The application store, device-signing keys and token files are never
	// SSH import candidates, including when scanning a copied home directory.
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		value := strings.ToLower(strings.TrimRight(part, " ."))
		if value == ".sskeys" || (strings.HasPrefix(value, "device-") && len(value) == len("device-")+64) ||
			(strings.HasPrefix(value, "locked-") && strings.HasSuffix(value, ".enc")) {
			return false
		}
	}
	return localName(name)
}

// LocalPath validates even a manually typed name before making it absolute.
// In particular, a drive-relative Windows name must not acquire a directory.
func LocalPath(name string) (string, error) {
	if safeName(name) && !strings.ContainsAny(name, "*?") {
		if path, err := filepath.Abs(name); err == nil && safeName(path) {
			return path, nil
		}
	}
	return "", errors.New("choose a regular local path outside the application store")
}

func Open(dir string) (*Source, error) {
	invalid := errors.New("choose a local SSH directory without symbolic links")
	dir, err := LocalPath(dir)
	if err != nil || filepath.Dir(dir) == dir || !localDrive(dir) {
		return nil, invalid
	}
	// Walk down from the volume root. Never probe through a linked parent.
	var parents []string
	for current := dir; filepath.Dir(current) != current; current = filepath.Dir(current) {
		parents = append(parents, current)
	}
	for _, current := range slices.Backward(parents) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || linked(info) {
			return nil, invalid
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, invalid
	}
	return &Source{root}, nil
}

func (s *Source) Close() error { return s.root.Close() }

// resolve is purely lexical. Only IdentityFile can return an absolute path.
// Includes stay within the selected directory even after home expansion.
func (s *Source) resolve(path string, identity bool) string {
	path = filepath.ToSlash(path)
	if rel, ok := strings.CutPrefix(path, "%d/"); ok {
		path = "~/" + rel
	}
	if !safeName(path) || strings.ContainsAny(path, "%$") || identity && strings.ContainsAny(path, "*?`|<>") {
		return ""
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." {
			return ""
		}
	}
	switch {
	case strings.HasPrefix(path, "~/.ssh/"):
		// A copied SSH setup must keep its own relative identity paths.
		path = path[len("~/.ssh/"):]
	case strings.HasPrefix(path, "~/") && identity:
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) || !safeName(home) {
			return ""
		}
		path = filepath.Join(home, path[2:])
	case strings.HasPrefix(path, "~"):
		return ""
	}
	if filepath.IsAbs(path) {
		path = filepath.Clean(path)
		rel, err := filepath.Rel(s.root.Name(), path)
		if err != nil || !filepath.IsLocal(rel) {
			if identity && safeName(path) && filepath.Dir(path) != path {
				return path
			}
			return ""
		}
		path = rel
	}
	if !filepath.IsLocal(path) || strings.Contains(path, ":") {
		return ""
	}
	return filepath.Clean(path)
}

func (s *Source) stat(path string) (fs.FileInfo, error) {
	if !safeName(path) || !filepath.IsLocal(path) || strings.Contains(path, ":") {
		return nil, fs.ErrInvalid
	}
	for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
		info, err := s.root.Lstat(dir)
		if err != nil || !info.IsDir() || linked(info) {
			return nil, fs.ErrInvalid
		}
	}
	info, err := s.root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linked(info) {
		return nil, fs.ErrInvalid
	}
	return info, nil
}

func (s *Source) names(dir string) ([]string, error) {
	info, err := s.stat(dir)
	if err != nil || !info.IsDir() {
		return nil, fs.ErrInvalid
	}
	f, err := s.root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxItems + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > maxItems {
		return nil, errors.New("too many files in the selected directory")
	}
	slices.Sort(names)
	return names, nil
}

func (s *Source) read(path string, limit int64) ([]byte, error) {
	info, err := s.stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fs.ErrInvalid
	}
	f, err := s.root.Open(path)
	if err != nil {
		return nil, fs.ErrInvalid
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !singleLink(f, actual) {
		return nil, fs.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		clear(data)
		return nil, fs.ErrInvalid
	}
	return data, nil
}

// Key is the only private-key read. The caller requests it after selection.
func (s *Source) Key(name string) ([]byte, error) {
	raw, err := s.read(name, maxKey)
	if err != nil {
		return nil, errors.New("choose a regular key file up to 32 KiB without symbolic or hard links")
	}
	return raw, nil
}

// Candidate represents one potential private file. Its contents are not
// inspected by Scan. Several aliases can legitimately refer to one file.
type Candidate struct {
	Name    string
	Missing bool
	Reason  string
	Targets []Target
	Choices []string
}

type Result struct {
	Files    []Candidate
	Warnings []string
	Skipped  int
}

// CheckExternal checks one path only after the user agrees to inspect it.
// Key repeats these checks when importing, in case the file has changed.
func CheckExternal(path string) error {
	if !filepath.IsAbs(path) || !safeName(path) {
		return errors.New("choose an absolute local key path")
	}
	s, err := Open(filepath.Dir(path))
	if err != nil {
		return errors.New("the parent folder is unavailable, linked or outside supported local storage")
	}
	defer s.Close()
	return s.checkFile(filepath.Base(path))
}

// checkFile reports metadata only and never includes a file's contents or
// untrusted operating system error in the selection screen.
func (s *Source) checkFile(name string) error {
	info, err := s.stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("file not found")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("permission denied")
	case err != nil:
		return errors.New("unsafe or inaccessible path")
	case !info.Mode().IsRegular():
		return errors.New("expected a regular file")
	case info.Size() == 0:
		return errors.New("empty file")
	case info.Size() > maxKey:
		return errors.New("file exceeds 32 KiB")
	}
	return nil
}

func (s *Source) exists(name string) bool {
	return s.checkFile(name) == nil
}

func possibleKey(name string) bool {
	low := strings.ToLower(name)
	if !safeName(name) || strings.HasPrefix(low, ".") || strings.HasSuffix(low, "~") {
		return false
	}
	for _, prefix := range []string{"known_hosts", "authorized_keys", "environment", "config", "ssh_known_hosts", "authorized_principals", "allowed_signers", "revoked_keys", "rc."} {
		if strings.HasPrefix(low, prefix) {
			return false
		}
	}
	if low == "rc" {
		return false
	}
	for _, suffix := range []string{".pub", ".conf", ".json", ".txt", ".log", ".crt", ".cer", ".bak", ".old", ".sh", ".ps1", ".enc"} {
		if strings.HasSuffix(low, suffix) {
			return false
		}
	}
	return true
}

func (s *Source) Available(names []string) []string {
	var available []string
	for _, name := range names {
		// External choices remain explicitly unverified until consent.
		if filepath.IsAbs(name) || s.exists(name) {
			available = append(available, name)
		}
	}
	return available
}

func (s *Source) DefaultKeys() []string {
	return s.Available([]string{"id_ed25519", "id_ecdsa", "id_rsa"})
}

// Scan groups concrete hosts by file. Names without a configured identity
// require a separate choice if there is more than one plausible default.
func (s *Source) Scan(config string, all bool) (Result, error) {
	p := parser{source: s, seen: make(map[string]bool), aliases: make(map[string]string)}
	if config != "" {
		if _, err := s.stat(config); !all || !errors.Is(err, fs.ErrNotExist) {
			if err := p.parse(config, 0); err != nil {
				return Result{}, err
			}
		}
	}
	groups := make(map[string][]Target)
	defaults := s.DefaultKeys()
	var result Result
	for _, alias := range p.aliases {
		target, names, ok := p.resolve(alias)
		if !ok {
			result.Skipped++
			p.warn("Skipped hosts with unsupported, dynamic or unsafe settings.")
			continue
		}
		if len(names) == 0 {
			target.Default = true
			if len(defaults) == 1 {
				names = defaults
			}
		}
		name := ""
		if len(names) == 1 {
			name = names[0]
		}
		if len(names) > 1 || len(names) == 1 && names[0] == "" {
			// Keep unresolved explicit identities separate. A common empty
			// filename does not mean these hosts share a key or a default.
			reason := "IdentityFile disabled or path unsupported"
			if len(names) > 1 {
				reason = "multiple IdentityFile choices"
			}
			result.Files = append(result.Files, Candidate{Missing: true, Reason: reason, Targets: []Target{target}, Choices: names})
			continue
		}
		groups[name] = append(groups[name], target)
	}
	if all {
		names, err := s.names(".")
		if err != nil {
			return Result{}, errors.New("cannot list the SSH directory, choose a specific key or config")
		}
		for _, name := range names {
			if _, found := groups[name]; !found && possibleKey(name) && !p.seen[name] && s.exists(name) {
				groups[name] = nil
			}
		}
	}
	result.Warnings = p.warnings
	for name, targets := range groups {
		slices.SortFunc(targets, func(a, b Target) int { return strings.Compare(a.Alias, b.Alias) })
		var reason string
		if name == "" {
			reason = "no IdentityFile or default key found"
			if len(defaults) > 1 {
				reason = "no IdentityFile and several possible default keys"
			}
		} else if !filepath.IsAbs(name) {
			if err := s.checkFile(name); err != nil {
				reason = err.Error()
			}
		}
		result.Files = append(result.Files, Candidate{Name: name, Missing: reason != "", Reason: reason, Targets: targets})
	}
	slices.SortFunc(result.Files, func(a, b Candidate) int {
		if a.Missing != b.Missing {
			if a.Missing {
				return 1
			}
			return -1
		}
		if a.Name == "" && b.Name == "" {
			return strings.Compare(a.Targets[0].Alias, b.Targets[0].Alias)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return result, nil
}

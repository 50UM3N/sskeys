// Package sshconfig maintains a single leading section of the user's OpenSSH config.
package sshconfig

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"

	"github.com/50UM3N/sskeys/internal/private"
)

// Host describes one local SSH alias. IdentityFile is an absolute filesystem path.
type Host struct {
	DefaultGitHub                                  bool
	Fallback                                       bool
	Alias, HostName, User, IdentityFile, ProxyJump string
	Port                                           int
}

var (
	githubUser    = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$")
	aliasPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	userPattern   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)
	dnsLabel      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	hostDirective = regexp.MustCompile(`(?i)^[ \t]*host(?:[ \t]*=[ \t]*|[ \t]+)(.*)$`)
)

// GitHubUser validates the login including enterprise-managed suffixes.
func GitHubUser(user string) bool { return githubUser.MatchString(user) }

func validAlias(alias string) bool {
	return aliasPattern.MatchString(alias) && !strings.HasSuffix(alias, ".")
}

func validAddress(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// CheckAlias accepts a literal SSH alias without overriding GitHub defaults.
func CheckAlias(alias string) error {
	if !validAlias(alias) {
		return errors.New("use an alias of up to 128 letters, digits, dots, dashes or underscores, starting with a letter or digit and without a trailing dot")
	}
	if strings.EqualFold(alias, "github.com") || strings.EqualFold(alias, "ssh.github.com") {
		return errors.New("choose a separate alias to keep other GitHub URLs unchanged")
	}
	return nil
}

// CheckHostName requires one bare address or DNS name.
func CheckHostName(host string) error {
	if !validAddress(host) {
		return errors.New("enter an IP address or DNS hostname without the port")
	}
	return nil
}

// CheckUser validates the literal OpenSSH login name.
func CheckUser(user string) error {
	if !userPattern.MatchString(user) {
		return errors.New("enter an SSH username of up to 64 letters, digits, dots, dashes or underscores, starting with a letter, digit or underscore")
	}
	return nil
}

// CheckPort excludes zero and values outside a TCP port.
func CheckPort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("enter an SSH port between 1 and 65535")
	}
	return nil
}

// CheckJump permits one distinct jump alias. render checks indirect cycles.
func CheckJump(alias, jump string) error {
	if jump != "" && (!validAlias(jump) || strings.EqualFold(jump, alias) || strings.EqualFold(jump, "none")) {
		return errors.New("enter a different SSH alias as the jump host or leave it empty")
	}
	return nil
}

// Validate applies the same checks as interactive prompts before a record
// can affect the config. File paths must be absolute without expansion.
func Validate(h Host) error {
	for _, err := range []error{CheckAlias(h.Alias), CheckHostName(h.HostName), CheckUser(h.User), CheckPort(h.Port), CheckJump(h.Alias, h.ProxyJump)} {
		if err != nil {
			return err
		}
	}
	return validateIdentity(h.IdentityFile)
}

func validateIdentity(file string) error {
	path := filepath.ToSlash(file)
	if !filepath.IsAbs(file) || strings.ContainsAny(path, "\\\"%$") || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return errors.New("the private key needs an absolute path without quotes, control characters, percent signs or dollar signs")
	}
	return nil
}

const (
	begin = "# BEGIN sskeys (managed)"
	end   = "# END sskeys (managed)"
)

// unmanaged accepts the generated block only at the top of the file. Refuse
// ambiguous delimiters instead of guessing which user lines to remove.
func unmanaged(config string) (string, error) {
	if !strings.Contains(config, begin) && !strings.Contains(config, end) {
		return config, nil
	}
	first, rest, _ := strings.Cut(config, "\n")
	if strings.TrimSuffix(first, "\r") == begin && strings.Count(config, begin) == 1 && strings.Count(config, end) == 1 {
		for rest != "" {
			var line string
			line, rest, _ = strings.Cut(rest, "\n")
			if strings.TrimSuffix(line, "\r") == end {
				return rest, nil
			}
		}
	}
	return "", errors.New("ambiguous sskeys markers in SSH config, expected one complete block at the top")
}

// CheckJumps walks a lower-case alias map once. An external jump alias is allowed.
func CheckJumps(jumps map[string]string) error {
	visited := make(map[string]string)
	for start := range jumps {
		for via := start; via != ""; via = jumps[via] {
			if visited[via] == start {
				return fmt.Errorf("ProxyJump loop involving SSH alias %q", via)
			}
			if visited[via] != "" {
				break
			}
			visited[via] = start
		}
	}
	return nil
}

// render puts aliases before defaults because OpenSSH generally uses the first
// matching setting. Host * restores the global scope for any existing preamble.
// ControlPath none prevents sharing an authenticated session across deploy keys.
func render(config string, hosts []Host) (string, error) {
	rest, err := unmanaged(config)
	if err != nil || len(hosts) == 0 {
		return rest, err
	}
	jumps := make(map[string]string, len(hosts))
	var block strings.Builder
	var fallback string
	exclude := []string{"!github.com", "!ssh.github.com"}
	fmt.Fprintln(&block, begin)
	for _, h := range hosts {
		if h.Fallback {
			if err := validateIdentity(h.IdentityFile); err != nil {
				return "", err
			}
			if fallback != "" {
				return "", errors.New("choose one default SSH key")
			}
			fallback = filepath.ToSlash(h.IdentityFile)
			continue
		}
		if err := Validate(h); err != nil {
			return "", err
		}
		names := h.Alias
		if h.DefaultGitHub {
			if _, ok := jumps["github.com"]; ok || h.HostName != "github.com" || h.User != "git" || h.Port != 22 || h.ProxyJump != "" {
				return "", errors.New("invalid default GitHub alias")
			}
			jumps["github.com"] = ""
			names += " github.com"
		}
		id := strings.ToLower(h.Alias)
		if _, exists := jumps[id]; exists {
			return "", fmt.Errorf("duplicate SSH alias %q", h.Alias)
		}
		jumps[id] = strings.ToLower(h.ProxyJump)
		exclude = append(exclude, "!"+h.Alias)
		fmt.Fprintf(&block, "Host %s\n    HostName %s\n    User %s\n    Port %d\n", names, h.HostName, h.User, h.Port)
		fmt.Fprintf(&block, "    IdentityFile \"%s\"\n    IdentitiesOnly yes\n    ControlPath none\n", filepath.ToSlash(h.IdentityFile))
		if h.ProxyJump != "" {
			fmt.Fprintf(&block, "    ProxyJump %s\n", h.ProxyJump)
		}
	}
	if err := CheckJumps(jumps); err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(rest, "\n") {
		if match := hostDirective.FindStringSubmatch(line); match != nil {
			args, _, _ := strings.Cut(match[1], "#")
			for _, pattern := range strings.Fields(strings.ReplaceAll(args, "\"", "")) {
				if validAlias(pattern) {
					exclude = append(exclude, "!"+pattern)
				}
				if _, exists := jumps[strings.ToLower(pattern)]; exists {
					return "", fmt.Errorf("SSH alias %q already exists outside the sskeys block, choose another name", pattern)
				}
			}
		}
	}
	if fallback != "" {
		patterns := strings.Join(exclude, " ")
		if len(patterns) > 8192 {
			return "", errors.New("too many aliases to safely configure a default identity")
		}
		fmt.Fprintf(&block, "Host * %s\n    IdentityFile \"%s\"\n", patterns, fallback)
	}
	fmt.Fprintln(&block, "Host *")
	fmt.Fprintln(&block, end)
	return block.String() + rest, nil
}

// readConfig gives status and sync the same view of the file and refuses
// symlinks. A fresh account can have neither a directory nor a config.
func readConfig(sshDir string) (string, error) {
	dir, err := os.Lstat(sshDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !dir.IsDir() || (runtime.GOOS != "windows" && dir.Mode().Perm()&0022 != 0) {
		return "", fmt.Errorf("expected %s to be a directory writable only by its owner, without symlinks", sshDir)
	}
	path := filepath.Join(sshDir, "config")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0200 == 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) {
		return "", fmt.Errorf("expected %s to be a regular file writable only by its owner, without symlinks", path)
	}
	data, err := private.Read(path)
	return string(data), err
}

// Current compares the file with the exact result of Apply, without creating
// directories or invoking ssh. Even evaluating a Match exec clause can run code.
func Current(sshDir string, hosts []Host) (bool, error) {
	config, err := readConfig(sshDir)
	if err != nil {
		return false, err
	}
	next, err := render(config, hosts)
	return next == config, err
}

// Apply atomically replaces the managed aliases and preserves the rest.
func Apply(sshDir string, hosts []Host) error {
	if err := os.Mkdir(sshDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	config, err := readConfig(sshDir)
	if err != nil {
		return err
	}
	next, err := render(config, hosts)
	if err != nil || next == config {
		return err
	}
	return private.Write(filepath.Join(sshDir, "config"), []byte(next))
}

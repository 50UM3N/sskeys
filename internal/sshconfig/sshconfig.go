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
	Alias, HostName, User, IdentityFile, ProxyJump string
	Port                                           int
}

var (
	aliasPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	userPattern   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)
	dnsLabel      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	hostDirective = regexp.MustCompile(`(?i)^[ \t]*host(?:[ \t]*=[ \t]*|[ \t]+)(.*)$`)
)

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

// Validate rejects SSH patterns, option injection and expandable paths before
// a key is created. The jump host is another alias, with its own login details.
func Validate(h Host) error {
	switch {
	case !validAlias(h.Alias):
		return errors.New("use an alias of up to 128 letters, digits, dots, dashes or underscores, starting with a letter or digit and without a trailing dot")
	case !validAddress(h.HostName):
		return errors.New("enter an IP address or DNS hostname without the port")
	case !userPattern.MatchString(h.User):
		return errors.New("enter an SSH username of up to 64 letters, digits, dots, dashes or underscores, starting with a letter, digit or underscore")
	case h.Port < 1 || h.Port > 65535:
		return errors.New("enter an SSH port between 1 and 65535")
	case h.ProxyJump != "" && (!validAlias(h.ProxyJump) || strings.EqualFold(h.ProxyJump, h.Alias) || strings.EqualFold(h.ProxyJump, "none")):
		return errors.New("enter a different SSH alias as the jump host or leave it empty")
	}
	path := filepath.ToSlash(h.IdentityFile)
	if !filepath.IsAbs(h.IdentityFile) || strings.ContainsAny(path, "\\\"%$") || strings.IndexFunc(path, unicode.IsControl) >= 0 {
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

// checkJumps walks each known alias once. An external jump alias is allowed.
func checkJumps(jumps map[string]string) error {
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
	fmt.Fprintln(&block, begin)
	for _, h := range hosts {
		if err := Validate(h); err != nil {
			return "", err
		}
		id := strings.ToLower(h.Alias)
		if _, exists := jumps[id]; exists {
			return "", fmt.Errorf("duplicate SSH alias %q", h.Alias)
		}
		jumps[id] = strings.ToLower(h.ProxyJump)
		fmt.Fprintf(&block, "Host %s\n    HostName %s\n    User %s\n    Port %d\n", h.Alias, h.HostName, h.User, h.Port)
		fmt.Fprintf(&block, "    IdentityFile \"%s\"\n    IdentitiesOnly yes\n    ControlPath none\n", filepath.ToSlash(h.IdentityFile))
		if h.ProxyJump != "" {
			fmt.Fprintf(&block, "    ProxyJump %s\n", h.ProxyJump)
		}
	}
	if err := checkJumps(jumps); err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(rest, "\n") {
		if match := hostDirective.FindStringSubmatch(line); match != nil {
			args, _, _ := strings.Cut(match[1], "#")
			for _, pattern := range strings.Fields(strings.ReplaceAll(args, "\"", "")) {
				if _, exists := jumps[strings.ToLower(pattern)]; exists {
					return "", fmt.Errorf("SSH alias %q already exists outside the sskeys block, choose another name", pattern)
				}
			}
		}
	}
	fmt.Fprintln(&block, "Host *")
	fmt.Fprintln(&block, end)
	return block.String() + rest, nil
}

// Apply atomically replaces the managed aliases. It never invokes ssh to read
// user settings, since even evaluating a Match exec clause can run commands.
func Apply(sshDir string, hosts []Host) error {
	if err := os.Mkdir(sshDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := os.Lstat(sshDir)
	if err != nil {
		return err
	}
	if !dir.IsDir() || (runtime.GOOS != "windows" && dir.Mode().Perm()&0022 != 0) {
		return fmt.Errorf("expected %s to be a directory writable only by its owner, without symlinks", sshDir)
	}
	path := filepath.Join(sshDir, "config")
	var config string
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0200 == 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) {
			return fmt.Errorf("expected %s to be a regular file writable only by its owner, without symlinks", path)
		}
		data, err := private.Read(path)
		if err != nil {
			return err
		}
		config = string(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	next, err := render(config, hosts)
	if err != nil || next == config {
		return err
	}
	return private.Write(path, []byte(next))
}

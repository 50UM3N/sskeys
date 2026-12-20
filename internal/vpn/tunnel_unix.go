//go:build linux || darwin

package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

func canStart() error { return nil }

// Only resolve system packages and the standard Homebrew and MacPorts paths.
// A caller's PATH is untrusted when sudo is involved.
func wireGuardTool(name string) (string, error) {
	dirs := []string{"/usr/bin", "/usr/sbin", "/bin", "/usr/local/bin", "/usr/local/sbin", "/run/current-system/sw/bin"}
	if runtime.GOOS == "darwin" {
		dirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin", "/usr/bin"}
	}
	for _, dir := range dirs {
		if path, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("install wireguard-tools, %s is missing from the standard installation directories", name)
}

// activeInterface uses the same root-only name mapping as wg-quick on Darwin.
// After disconnect its parent directory can still be private to root, so a
// permission error from Stat tells us nothing about the file's existence.
func (q query) activeInterface(_ string) (string, bool, error) {
	name := tunnel
	if runtime.GOOS == "darwin" {
		const mapping = "/var/run/wireguard/sskeys.name"
		if _, err := os.Stat(mapping); errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		const readMapping = `if [ -f "$1" ]; then /bin/cat "$1"; fi`
		raw, err := q.elevated("", true, "/bin/sh", "-c", readMapping, "sskeys", mapping)
		if err != nil {
			return "", false, fmt.Errorf("cannot read WireGuard's macOS interface name: %w", err)
		}
		if raw == "" {
			return "", false, nil
		}
		name = strings.TrimSpace(raw)
		if !regexp.MustCompile(`^utun[0-9]+$`).MatchString(name) {
			return "", false, errors.New("unexpected macOS WireGuard interface name")
		}
	}
	list, err := net.Interfaces()
	if err != nil {
		return "", false, err
	}
	for _, iface := range list {
		if iface.Name == name {
			return name, false, nil
		}
	}
	return "", false, nil
}

func (q query) show(args ...string) (string, error) {
	wg, err := wireGuardTool("wg")
	if err != nil {
		return "", err
	}
	text, err := q.elevated("", true, wg, append([]string{"show"}, args...)...)
	if err != nil {
		return "", fmt.Errorf("cannot query WireGuard, check sudo permissions: %w", err)
	}
	return text, nil
}

// The root process receives the validated bytes over stdin, so replacing a
// user-writable file after validation cannot introduce wg-quick hooks. Neither
// config text nor paths are interpolated into shell source.
const quickScript = `set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset WG_QUICK_USERSPACE_IMPLEMENTATION
umask 077
dir=$(mktemp -d /tmp/sskeys.XXXXXXXX)
trap 'rm -f "$dir/sskeys.conf"; rmdir "$dir"' EXIT
cat > "$dir/sskeys.conf"
PATH="$3:$PATH" "$1" "$2" "$dir/sskeys.conf" 2>/dev/null`

func switchTunnel(_ string, cfg Config, up bool) error {
	quick, err := wireGuardTool("wg-quick")
	if err != nil {
		return err
	}
	if _, err := wireGuardTool("wg"); err != nil {
		return err
	}
	action := "down"
	if up {
		action = "up"
	}
	_, err = (query{}).elevated(cfg.Text, false, "/bin/sh", "-c", quickScript, "sskeys", quick, action, filepath.Dir(quick))
	if err != nil {
		return fmt.Errorf("wg-quick %s failed, check sudo, DNS tools and existing routes: %w", action, err)
	}
	return nil
}

func (q query) elevated(stdin string, capture bool, exe string, args ...string) (string, error) {
	if q.quiet {
		switch filepath.Dir(exe) {
		case "/bin", "/usr/bin", "/usr/sbin":
		default:
			return "", errors.New("check VPN status interactively to authorize WireGuard")
		}
	}
	if os.Geteuid() != 0 {
		args = append([]string{"--", exe}, args...)
		if q.quiet {
			args = append([]string{"-n"}, args...)
		}
		exe = "/usr/bin/sudo"
	}
	return run(stdin, capture, exe, args...)
}

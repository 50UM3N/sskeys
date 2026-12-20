//go:build linux || darwin

package vpn

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

func canStart() error { return nil }

// Only resolve system packages and the standard Homebrew and MacPorts paths.
// A caller's PATH is untrusted when sudo is involved.
func wireGuardTool(name string) (string, error) {
	dirs := []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/run/current-system/sw/bin"}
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

//go:embed session.sh
var quickScript string

// sessionCommand authorizes one fixed helper for both up and down. No private
// material is included in the arguments. Only the two public identities are
// needed to verify ownership again before removal.
func sessionCommand(ctx context.Context, cfg Config, action string) (*exec.Cmd, error) {
	quick, err := wireGuardTool("wg-quick")
	if err != nil {
		return nil, err
	}
	wg, err := wireGuardTool("wg")
	if err != nil {
		return nil, err
	}
	exe := "/bin/sh"
	args := []string{"-c", quickScript, "sskeys", quick, wg, filepath.Dir(quick), action, cfg.localKey, cfg.peerKey, runtime.GOOS}
	if os.Geteuid() != 0 {
		args = append([]string{"--", exe}, args...)
		exe = "/usr/bin/sudo"
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	return cmd, nil
}

// stopTunnel is the explicit recovery path for a matching legacy tunnel.
func stopTunnel(_ string, cfg Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd, err := sessionCommand(ctx, cfg, "down")
	if err != nil {
		return err
	}
	cmd.Stdin = strings.NewReader(cfg.Text + "END\n")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not verify and stop WireGuard: %w", err)
	}
	return nil
}

// startSession owns both ends of the lifetime protocol. Closing the input
// pipe on any exit lets the same privileged helper undo its work without
// renewing sudo credentials or reading the user's profile again.
func startSession(_ string, cfg Config) (*Session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd, err := sessionCommand(ctx, cfg, "up")
	if err != nil {
		cancel()
		return nil, err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		in.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	closeSession := sync.OnceValue(func() error {
		in.Close()
		timer := time.AfterFunc(25*time.Second, cancel)
		defer timer.Stop()
		defer cancel()
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("WireGuard helper exited: %w", err)
		}
		return nil
	})
	reader := bufio.NewReader(out)
	exchange := func(request string, timeout time.Duration) (string, error) {
		deadline := time.Now().Add(timeout)
		if stream, ok := in.(*os.File); ok {
			_ = stream.SetWriteDeadline(deadline)
		}
		if _, err := io.WriteString(in, request); err != nil {
			return "", err
		}
		if stream, ok := out.(*os.File); ok {
			_ = stream.SetReadDeadline(deadline)
		}
		line, err := reader.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	ready, err := exchange(cfg.Text+"END\n", 90*time.Second)
	if err != nil || ready != "ready" {
		return nil, errors.Join(errors.New("WireGuard could not start, check administrator access, kernel support and routes"), closeSession())
	}
	cfg.Text = ""
	status := func() (State, error) {
		line, err := exchange("status\n", 5*time.Second)
		if err != nil {
			return State{}, errors.New("cannot read the session handshake")
		}
		return readState(cfg, cfg.localKey, line)
	}
	return &Session{stop: closeSession, status: status}, nil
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

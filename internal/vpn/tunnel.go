package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const tunnel = "sskeys"

// State separates an active interface from evidence that the peer responded.
// A zero LastHandshake means no handshake has been observed.
type State struct {
	Up            bool
	Installed     bool // Windows tunnel service, including a stopped service
	LastHandshake time.Time
}

type query struct{ quiet bool }

// Status reports this profile's handshake, including stale timestamps.
func Status(path string) (State, error) {
	return query{}.status(path)
}

// StatusQuiet checks the startup panel without ever asking for sudo credentials.
func StatusQuiet(path string) (State, error) {
	return query{quiet: true}.status(path)
}

func (q query) status(path string) (State, error) {
	cfg, err := load(path)
	if err != nil {
		return State{}, err
	}
	return q.inspect(path, cfg)
}

// Up starts the saved tunnel. Call Status to check for a handshake afterwards.
func Up(path string) error {
	if err := canStart(); err != nil {
		return err
	}
	return change(path, true)
}

// Down only stops the tunnel matching both the local key and the saved peer.
func Down(path string) error {
	return change(path, false)
}

// CanReplace is for recovery from an unreadable profile. No profile data
// reaches WireGuard, and any doubt about an existing tunnel blocks replacement.
func CanReplace(path string) error {
	if !filepath.IsAbs(path) || filepath.Base(path) != tunnel+".conf" {
		return errors.New("expected an absolute path to sskeys.conf")
	}
	name, installed, err := (query{}).activeInterface(path)
	if err != nil {
		return err
	}
	if name != "" || installed {
		return errors.New("stop the sskeys tunnel and remove its service before replacing the damaged profile")
	}
	return nil
}

func change(path string, up bool) error {
	cfg, err := load(path)
	if err != nil {
		return err
	}
	state, err := (query{}).inspect(path, cfg)
	if err != nil || (up && state.Up) || (!up && !state.Up && !state.Installed) {
		return err
	}
	return switchTunnel(path, cfg, up)
}

// load checks the saved file again before either up or down can execute.
func load(path string) (Config, error) {
	if !filepath.IsAbs(path) || filepath.Base(path) != tunnel+".conf" {
		return Config{}, errors.New("expected an absolute path to sskeys.conf")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Config{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return Config{}, errors.New("expected a regular WireGuard profile under 64 KiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	cfg, err := Parse(string(raw))
	if err != nil {
		return Config{}, err
	}
	if string(raw) != cfg.Text {
		return Config{}, errors.New("saved WireGuard profile changed outside sskeys, import it again")
	}
	return cfg, nil
}

func (q query) inspect(path string, cfg Config) (State, error) {
	name, installed, err := q.activeInterface(path)
	if err != nil || name == "" {
		return State{Installed: installed}, err
	}
	local, err := q.show(name, "public-key")
	if err != nil {
		return State{}, err
	}
	handshakes, err := q.show(name, "latest-handshakes")
	if err != nil {
		return State{}, err
	}
	state, err := readState(cfg, local, handshakes)
	state.Installed = installed
	return state, err
}

func readState(cfg Config, local, handshakes string) (State, error) {
	fields := strings.Fields(handshakes)
	if strings.TrimSpace(local) != cfg.localKey || len(fields) != 2 || fields[0] != cfg.peerKey {
		return State{}, errors.New("another WireGuard tunnel uses the name sskeys, leaving it unchanged")
	}
	epoch, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || epoch < 0 {
		return State{}, errors.New("unexpected WireGuard handshake timestamp")
	}
	s := State{Up: true}
	if epoch > 0 {
		s.LastHandshake = time.Unix(epoch, 0)
	}
	return s, nil
}

// run only allows interactive sudo diagnostics through. The Unix wrapper
// suppresses wg-quick's own stderr, which may quote a private key.
// Only small state queries capture stdout. The macOS routing monitor can keep
// wg-quick's descriptors open after it exits.
func run(stdin string, capture bool, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.WaitDelay = time.Second
	if tool == "/usr/bin/sudo" && len(args) > 0 && args[0] == "--" {
		cmd.Stderr = os.Stderr
	}
	var output bytes.Buffer
	if capture {
		cmd.Stdout = &output
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%s timed out, check the tunnel status", filepath.Base(tool))
		}
		return "", fmt.Errorf("%s failed (%w)", filepath.Base(tool), err)
	}
	return output.String(), nil
}

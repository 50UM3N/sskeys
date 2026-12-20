package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/vpn"
)

func (a *app) startVPN() error {
	if err := a.vpnAction(""); err != nil {
		if errors.Is(err, io.EOF) {
			return err
		}
		fmt.Fprintln(os.Stderr, "VPN:", err)
		fmt.Println("Continuing with local keys. Skipping the panel leaves existing connections unchanged.")
	}
	return nil
}

func (a *app) vpnAction(action string) error {
	path := filepath.Join(a.dir, "sskeys.conf")
	if action == "" {
		return a.panel(path)
	}
	if action == "status" {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			fmt.Println("No saved WireGuard profile.")
			return nil
		}
		s, err := vpn.Status(path)
		if err == nil {
			printState(s)
		}
		return err
	}
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	switch action {
	case "setup":
		return a.setupVPN(path)
	case "up":
		return a.connect(path)
	case "down":
		if err := vpn.Down(path); err != nil {
			return err
		}
		fmt.Println("Disconnected sskeys. The profile remains saved.")
		return nil
	default:
		return errors.New("use vpn setup, up, status or down")
	}
}

func recent(s vpn.State) bool {
	age := time.Since(s.LastHandshake)
	return s.Up && age >= 0 && age <= 3*time.Minute
}

func printState(s vpn.State) {
	switch {
	case !s.Up && s.Installed:
		fmt.Println("  Tunnel      stopped, service still installed. Use sskeys vpn down to remove it.")
	case !s.Up:
		fmt.Println("  Tunnel      disconnected")
	case recent(s):
		fmt.Printf("  Tunnel      connected, last handshake %s ago\n", time.Since(s.LastHandshake).Round(time.Second))
	default:
		fmt.Println("  Tunnel      up, no recent handshake")
		if !s.LastHandshake.IsZero() {
			fmt.Println("  Last seen  ", s.LastHandshake.Local().Format(time.RFC3339))
		}
		fmt.Println("  The peer may have expired, be offline or be idle. Paste a new profile if needed.")
	}
}

func printRoutes(cfg vpn.Config) {
	fmt.Printf("  Endpoint    %s\n  Routes      %s\n", cfg.Endpoint, cfg.AllowedIPs)
	if cfg.DNS != "" {
		fmt.Println("  DNS        ", cfg.DNS)
	}
	if cfg.FullTunnel {
		fmt.Println("  WARNING  A default route sends traffic through this VPN and may interrupt SSH.")
	}
}

// Startup uses a non-interactive status query. Only an explicit check or a
// tunnel change can request administrator privileges.
func (a *app) panel(path string) error {
	fmt.Println("\n  WIREGUARD   /   sskeys")
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		fmt.Println("  No saved profile. Paste a WireGuard client config or skip for local keys.")
		ok, err := a.confirm("Paste a profile now?")
		if err != nil || !ok {
			return err
		}
		for {
			err = a.vpnAction("setup")
			if err == nil || errors.Is(err, io.EOF) {
				return err
			}
			fmt.Fprintln(os.Stderr, "VPN:", err)
			retry, e := a.confirm("Paste a new profile now? Press Enter to continue locally.")
			if e != nil || !retry {
				return e
			}
		}
	}
	if err != nil {
		return err
	}
	data, err := private.Read(path)
	if err != nil {
		return err
	}
	cfg, err := vpn.Parse(string(data))
	if err != nil {
		fmt.Println("  Saved profile needs attention.", err)
		ok, e := a.confirm("Paste a replacement profile?")
		if e != nil || !ok {
			return e
		}
		return a.vpnAction("setup")
	}
	printRoutes(cfg)
	state, err := vpn.StatusQuiet(path)
	if err != nil {
		fmt.Println("  Status unavailable.", err)
	} else {
		printState(state)
	}
	for {
		choice, err := a.ask("Connect (c), new profile (n), check (s), disconnect (d), continue locally (Enter)", "")
		if err != nil {
			return err
		}
		choice = strings.ToLower(choice)
		switch choice {
		case "", "skip", "k", "q":
			return nil
		case "c":
			err = a.vpnAction("up")
		case "n":
			err = a.vpnAction("setup")
		case "s":
			err = a.vpnAction("status")
		case "d":
			err = a.vpnAction("down")
		default:
			continue
		}
		if errors.Is(err, io.EOF) {
			return err
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "VPN:", err)
		} else if choice != "s" {
			return nil
		}
	}
}

func (a *app) setupVPN(path string) error {
	fmt.Println("Paste one trusted client config. Type END on a separate line, then press Enter.")
	raw, err := a.secret("WireGuard config (hidden)", true)
	if err != nil {
		return err
	}
	defer clear(raw)
	cfg, err := vpn.Parse(string(raw))
	if err != nil {
		return err
	}
	printRoutes(cfg)
	old, err := private.Read(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if old != nil {
		ok, err := a.confirm("Disconnect the previous sskeys tunnel and replace its saved profile?")
		if err != nil || !ok {
			return err
		}
		if previous, parseErr := vpn.Parse(string(old)); parseErr != nil || previous.Text != string(old) {
			err = vpn.CanReplace(path)
		} else {
			err = vpn.Down(path)
		}
		if err != nil {
			return err
		}
	} else {
		ok, err := a.confirm("Save this private profile on this machine?")
		if err != nil || !ok {
			return err
		}
	}
	if err := private.Write(path, []byte(cfg.Text)); err != nil {
		return err
	}
	fmt.Println("Profile saved.")
	return a.connect(path)
}

func (a *app) connect(path string) error {
	raw, err := private.Read(path)
	if os.IsNotExist(err) {
		return errors.New("run sskeys vpn setup to paste a profile first")
	}
	if err != nil {
		return err
	}
	cfg, err := vpn.Parse(string(raw))
	if err != nil {
		return err
	}
	printRoutes(cfg)
	if runtime.GOOS == "windows" {
		fmt.Println("  Windows keeps the tunnel service across restarts until sskeys vpn down.")
	}
	ok, err := a.confirm("Connect this machine to the VPN now?")
	if err != nil || !ok {
		return err
	}
	if err := vpn.Up(path); err != nil {
		return err
	}
	fmt.Println("Checking for a WireGuard handshake...")
	deadline := time.Now().Add(12 * time.Second)
	for {
		state, err := vpn.Status(path)
		if err != nil {
			return err
		}
		if recent(state) {
			printState(state)
			return nil
		}
		if time.Now().After(deadline) {
			printState(state)
			return errors.New("no recent handshake. Use sskeys vpn down to stop the tunnel or sskeys vpn setup for a fresh profile")
		}
		time.Sleep(time.Second)
	}
}

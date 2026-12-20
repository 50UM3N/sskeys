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

// startVPN lets the direct key-creation commands proceed when a tunnel
// cannot be inspected or connected.
func (a *app) startVPN() error {
	if err := a.vpnAction(""); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, errCancelled) {
			return err
		}
		fmt.Fprintln(os.Stderr, "VPN:", err)
		fmt.Println("Continuing with local keys. Skipping the panel leaves existing connections unchanged.")
	}
	return nil
}

// vpnAction keeps inspection read-only and serializes each tunnel change.
func (a *app) vpnAction(action string) error {
	path := filepath.Join(a.dir, "sskeys.conf")
	if action == "" {
		return a.panel(path)
	}
	if action == "status" {
		heading("WireGuard   /   sskeys")
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			fmt.Println("  No saved WireGuard profile. Run sskeys vpn setup to import one.")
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

// recent requires a plausible, recent handshake on this active interface.
func recent(s vpn.State) bool {
	age := time.Since(s.LastHandshake)
	return s.Up && age >= 0 && age <= 3*time.Minute
}

// tunnelSummary distinguishes a live interface from evidence the peer
// responded. A stale handshake alone never establishes remote expiry.
func tunnelSummary(s vpn.State) string {
	switch {
	case !s.Up && s.Installed:
		return paint(caution, "Stopped") + "   Service installed"
	case !s.Up:
		return "Disconnected   Profile saved"
	case recent(s):
		return paint(good, "Connected") + "   Handshake " + time.Since(s.LastHandshake).Round(time.Second).String() + " ago"
	case s.LastHandshake.IsZero():
		return paint(caution, "Tunnel up") + "   No handshake yet"
	default:
		return paint(caution, "Tunnel up") + "   No recent handshake"
	}
}

// printState provides context and recovery for the connection panel.
func printState(s vpn.State) {
	field("Tunnel", tunnelSummary(s))
	if !s.Up && s.Installed {
		fmt.Println("  Use sskeys vpn down to remove the stopped service.")
	}
	if !s.LastHandshake.IsZero() {
		field("Last seen", s.LastHandshake.Local().Format(time.RFC3339))
	}
	if s.Up && !recent(s) {
		fmt.Println("  The peer may be idle, offline or expired. Check with the VPN administrator.")
	}
}

// printRoutes shows the routing impact before any save or connection.
func printRoutes(cfg vpn.Config) {
	field("Endpoint", cfg.Endpoint)
	field("Routes", cfg.AllowedIPs)
	if cfg.DNS != "" {
		field("DNS", cfg.DNS)
	}
	if cfg.FullTunnel {
		fmt.Println("  " + paint(caution, "WARNING") + "  A default route sends traffic through this VPN and may interrupt SSH.")
	}
}

// Startup uses a non-interactive status query. Only an explicit check or a
// tunnel change can request administrator privileges.
func (a *app) panel(path string) error {
	heading("WireGuard   /   sskeys")
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		fmt.Println("  No saved profile. Paste a WireGuard client config or skip for local keys.")
		ok, err := a.confirm("Paste a profile now?")
		if err != nil || !ok {
			return err
		}
		for {
			err = a.vpnAction("setup")
			if err == nil || errors.Is(err, io.EOF) || errors.Is(err, errCancelled) {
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
		fmt.Println("\n  " + paint(accent, "C") + "  Connect      " + paint(accent, "D") + "  Disconnect")
		fmt.Println("  " + paint(accent, "S") + "  Check        " + paint(accent, "N") + "  Replace profile")
		choice, err := a.ask("Action (Enter to continue)", "")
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
		if errors.Is(err, io.EOF) || errors.Is(err, errCancelled) {
			return err
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "VPN:", err)
		} else if choice != "s" {
			return nil
		}
	}
}

// setupVPN previews a validated profile and asks before replacing any
// previous profile. Connecting is a separate, explicit choice.
func (a *app) setupVPN(path string) error {
	heading("Import WireGuard profile")
	fmt.Println("  Paste one trusted client config. Type END on a separate line, then press Enter.")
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
	fmt.Println(paint(good, "  Profile saved."))
	return a.confirmConnection(path)
}

// connect previews a saved profile before asking for an explicit connection.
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
	heading("Connect WireGuard")
	printRoutes(cfg)
	return a.confirmConnection(path)
}

// confirmConnection waits for a recent handshake after WireGuard starts.
func (a *app) confirmConnection(path string) error {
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

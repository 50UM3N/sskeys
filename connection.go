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
		s, err := a.tunnelState(path, false)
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
		if a.session != nil {
			return a.disconnect()
		}
		if err := vpn.Down(path); err != nil {
			return err
		}
		fmt.Println("Disconnected sskeys. The profile remains saved.")
		return nil
	default:
		return errors.New("use vpn setup, up, status or down")
	}
}

// tunnelState uses the current session's authenticated helper when possible.
func (a *app) tunnelState(path string, quiet bool) (vpn.State, error) {
	if a.session != nil {
		return a.session.Status()
	}
	if quiet {
		return vpn.StatusQuiet(path)
	}
	return vpn.Status(path)
}

// disconnect releases only resources acquired by this invocation.
func (a *app) disconnect() error {
	a.signOut()
	session := a.session
	a.session = nil
	if err := session.Close(); err != nil {
		return fmt.Errorf("could not confirm VPN cleanup, check WireGuard status: %w", err)
	}
	fmt.Println("  WireGuard disconnected. Profile saved.")
	return nil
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
		printTools(vpn.Config{})
		fmt.Println("  No saved profile. Paste a WireGuard client config or skip for local keys.")
		ok, err := a.confirm("Paste a profile now?")
		if err != nil || !ok {
			return err
		}
		return a.vpnAction("setup")
	}
	if err != nil {
		return err
	}
	cfg, err := vpn.Load(path)
	if err != nil {
		fmt.Println("  Saved profile needs attention.", err)
		ok, e := a.confirm("Paste a replacement profile?")
		if e != nil || !ok {
			return e
		}
		return a.vpnAction("setup")
	}
	printRoutes(cfg)
	printTools(cfg)
	state, err := a.tunnelState(path, true)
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
	var cfg vpn.Config
	for {
		raw, err := a.secret("WireGuard config (hidden)", true)
		if err != nil {
			return err
		}
		cfg, err = vpn.Parse(string(raw))
		clear(raw)
		if err == nil {
			break
		}
		if !a.tty {
			return err
		}
		fmt.Fprintln(os.Stderr, "  Profile:", err)
		retry, err := a.confirm("Paste the corrected profile?")
		if err != nil || !retry {
			return err
		}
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
		if a.session != nil {
			err = a.disconnect()
		} else if previous, parseErr := vpn.Parse(string(old)); parseErr != nil || previous.Text != string(old) {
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
	return a.confirmConnection(path, cfg)
}

// connect previews a saved profile before asking for an explicit connection.
func (a *app) connect(path string) error {
	cfg, err := vpn.Load(path)
	if os.IsNotExist(err) {
		return errors.New("run sskeys vpn setup to paste a profile first")
	}
	if err != nil {
		return err
	}
	heading("Connect WireGuard")
	printRoutes(cfg)
	return a.confirmConnection(path, cfg)
}

// printTools reports local prerequisites without installing or prompting.
func printTools(cfg vpn.Config) {
	plan, _ := vpn.CheckTools(cfg)
	if len(plan.Missing) == 0 {
		field("Tools", paint(good, "Ready"))
	} else {
		field("Missing", strings.Join(plan.Missing, ", "))
	}
}

// prepareTools keeps installation separate from saving the private profile.
// Only an interactive user can authorize a change to system software.
func (a *app) prepareTools(cfg vpn.Config) error {
	plan, err := vpn.CheckTools(cfg)
	if err != nil {
		return err
	}
	if len(plan.Missing) == 0 {
		return nil
	}
	field("Missing", strings.Join(plan.Missing, ", "))
	field("Install", plan.Method)
	if !a.tty {
		return errors.New("open sskeys in a terminal to approve installation, your profile is saved")
	}
	fmt.Println("  This installs system software. You may be asked for administrator access.")
	ok, err := a.confirm("Install now and continue connecting?")
	if err != nil {
		return err
	}
	if !ok {
		fmt.Println("  Setup skipped. Your profile is saved for the next connection.")
		return errCancelled
	}
	if err := plan.Install(a.ctx, cfg); err != nil {
		return fmt.Errorf("%w. Profile saved, choose Connect to retry", err)
	}
	field("Tools", paint(good, "Ready"))
	return nil
}

// confirmConnection owns the tunnel from startup, including the time before
// the first handshake. Failed attempts are torn down before returning.
func (a *app) confirmConnection(path string, cfg vpn.Config) (err error) {
	if a.session != nil {
		fmt.Println("  This session already owns the tunnel. Choose Check or Disconnect.")
		return nil
	}
	if runtime.GOOS == "windows" {
		fmt.Println("  WireGuard setup and tunnel changes require an Administrator terminal.")
	}
	ok, err := a.confirm("Connect until you exit sskeys?")
	if err != nil || !ok {
		return err
	}
	if err := a.prepareTools(cfg); err != nil {
		if errors.Is(err, errCancelled) {
			return nil
		}
		return err
	}
	if err := a.ctx.Err(); err != nil {
		return err
	}
	a.session, err = vpn.Start(path, cfg)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if cleanupErr := a.disconnect(); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	fmt.Println("Checking for a WireGuard handshake...")
	deadline := time.Now().Add(12 * time.Second)
	for {
		state, err := a.session.Status()
		if err != nil {
			return err
		}
		if recent(state) {
			printState(state)
			fmt.Println("  Keep sskeys open. Exiting will disconnect this tunnel.")
			return nil
		}
		if time.Now().After(deadline) {
			printState(state)
			return errors.New("no recent handshake. Check the peer and network, then choose Connect to retry")
		}
		select {
		case <-a.ctx.Done():
			return a.ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

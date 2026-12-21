package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/50UM3N/sskeys/internal/vpn"
)

func (a *app) vpnProfile() string { return filepath.Join(a.dir, "sskeys.conf") }

// A route describes which interface the OS would choose. Only a verified
// HTTPS response can establish that the configured Box is available.
func showRoute(r vpn.RouteReport, boxIP string, detail bool) {
	if len(r.VPNs) != 0 {
		field("Active VPNs", strings.Join(r.VPNs, ", "))
	} else if detail {
		field("Active VPNs", "None identified")
	}
	if boxIP == "" {
		return
	}
	if r.BoxInterface == "" {
		if detail {
			field("Box route", "Interface unknown")
		}
		return
	}
	route := r.BoxInterface
	if r.BoxVPN {
		route += "   VPN"
	}
	field("Box route", route)
}

// printNetwork shows ownership independently from reachability. A matching
// profile, adapter name or handshake never transfers ownership to this app.
func (a *app) printNetwork(detail bool) error {
	path := a.vpnProfile()
	state, stateErr := a.tunnelState(path, true)
	s, _ := a.boxSettings()
	var cfg vpn.Config
	if detail && !state.Up && !state.Installed && a.session == nil && !os.IsNotExist(stateErr) {
		var err error
		cfg, err = vpn.Load(path)
		if stateErr == nil {
			stateErr = err
		}
	}
	report, routeErr := vpn.InspectRoutes(cfg, s.IP)
	switch {
	case os.IsNotExist(stateErr) && len(report.VPNs) != 0:
		field("WireGuard", "No sskeys profile")
		stateErr = nil
	case os.IsNotExist(stateErr):
		field("WireGuard", "No saved profile   7  Set up")
		stateErr = nil
	case stateErr != nil:
		field("WireGuard", paint(caution, "Status unavailable")+"   7  Check profile")
		if detail {
			field("Profile", stateErr.Error())
		}
	case detail:
		printState(state)
	case !state.Up && !state.Installed && len(report.VPNs) > 0:
		field("WireGuard", "Saved sskeys profile idle")
	default:
		field("WireGuard", tunnelSummary(state))
	}
	if routeErr == nil {
		showRoute(report, s.IP, detail)
	}
	switch {
	case a.session != nil:
		field("On exit", "Disconnect this sskeys tunnel only")
	case state.Up || len(report.VPNs) > 0 || report.BoxVPN:
		field("On exit", "Keep external connections open")
	case detail:
		field("On exit", "No tunnel owned by this session")
	}
	if routeErr != nil {
		if detail {
			field("Network", paint(caution, routeErr.Error()))
		} else {
			field("Network", paint(caution, "Route check incomplete")+"   O → 4  Diagnostics")
		}
	} else if detail && cfg.Text != "" {
		printRoutes(cfg)
		if len(report.Conflicts) > 0 {
			showConflicts(report)
		} else if stateErr == nil {
			field("Preflight", "No known route conflicts")
		}
	}
	return errors.Join(stateErr, routeErr)
}

func showConflicts(r vpn.RouteReport) {
	for _, conflict := range r.Conflicts {
		field("Conflict", paint(caution, conflict))
	}
	fmt.Println("  Connection blocked. Existing connections are unchanged.")
}

// reviewNetwork runs before tool installation or elevation. Start repeats
// the safety check because interfaces may change while waiting for consent.
func (a *app) reviewNetwork(cfg vpn.Config) (bool, error) {
	s, _ := a.boxSettings()
	state, stateErr := a.tunnelState(a.vpnProfile(), true)
	if state.Up || state.Installed {
		printState(state)
		fmt.Println("  The existing sskeys tunnel or service will stay unchanged.")
		return false, nil
	}
	report, err := vpn.InspectRoutes(cfg, s.IP)
	if err != nil {
		return false, fmt.Errorf("cannot check for VPN conflicts, keeping existing connections: %w", err)
	}
	showRoute(report, s.IP, false)
	if err := report.Check(); err != nil {
		showConflicts(report)
		if !a.tty {
			return false, err
		}
		return false, a.conflictMenu(s)
	}
	if stateErr != nil {
		return false, stateErr
	}
	if len(report.VPNs) > 0 {
		fmt.Println("  Another VPN is active. Only the new sskeys tunnel will close on exit.")
	}
	return true, nil
}

// A conflict has no force option. Retry probes the existing route, and
// offline applies only to this run without changing the stored preference.
func (a *app) conflictMenu(s boxSettings) error {
	for {
		if s.IP != "" && !s.Offline && !a.localOnly {
			fmt.Println("  [1] Retry Box over the existing network")
		}
		fmt.Println("  [2] Work offline this run   [3] Network details   [0] Back")
		choice, err := a.ask("Choose", "0")
		if err != nil {
			return err
		}
		switch choice {
		case "1":
			if s.IP == "" || s.Offline || a.localOnly {
				continue
			}
			a.refreshBox(false)
			a.printBox()
			if !a.health.needsNetwork() {
				return nil
			}
		case "2":
			a.signOut()
			a.localOnly = true
			fmt.Println("  Offline for this run. Existing VPN connections stay open.")
			return nil
		case "3":
			a.printNetwork(true)
		case "0", "q", "Q":
			return nil
		}
	}
}

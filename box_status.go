package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/vpn"
)

// A nonempty API version means the last HTTPS catalog check succeeded.
// A compatible server can still refuse this installation's session.
type boxHealth struct {
	apiVersion string
	problem    error
}

// observeBox records discovery and session checks for the selected server.
// Never send a logout or forget a stored app token on a version mismatch.
func (a *app) observeBox(client *box.Client, err error) {
	a.health = boxHealth{problem: err}
	if errors.Is(err, box.ErrUpgrade) {
		if a.client != nil {
			a.client.Discard()
			a.client = nil
		}
		a.signOut()
		return
	}
	if client != nil && (err == nil || errors.Is(err, box.ErrUnauthorized)) {
		a.health.apiVersion = client.APIVersion
	}
}

// probeSession refreshes compatibility and authorization together on both
// manual refresh and foreground Box operations.
func (a *app) probeSession(ctx context.Context) error {
	err := a.client.Session(ctx)
	a.observeBox(a.client, err)
	if errors.Is(err, box.ErrUnauthorized) {
		a.signOut()
		a.signedOut = true
	}
	return err
}

func printCatalog(apiVersion string) {
	field("Catalog", paint(good, "Compatible")+"   sskeys "+version+"   Box API "+apiVersion)
}

// startup offers the saved profile once on a real terminal. Never take
// ownership of an existing tunnel or stop local work after a failed check.
func (a *app) startup() error {
	s, _ := a.boxSettings()
	if s.Offline {
		return nil
	}
	if a.tty {
		path := filepath.Join(a.dir, "sskeys.conf")
		if state, err := a.tunnelState(path, true); err == nil && !state.Up && !state.Installed {
			if vpn.ExternalUp() && s.IP != "" {
				a.refreshBox(true)
				if a.health.apiVersion != "" || errors.Is(a.health.problem, box.ErrCertificate) || errors.Is(a.health.problem, box.ErrUpgrade) {
					return nil
				}
			}
			if err = a.vpnAction("up"); err != nil && !errors.Is(err, errCancelled) {
				if a.ctx.Err() != nil {
					return a.ctx.Err()
				}
				fmt.Fprintln(os.Stderr, "  VPN:", err)
			}
		}
	}
	a.refreshBox(a.tty)
	return nil
}

// refreshBox probes once at startup, on explicit refresh or after a network
// change. It never retries a mutation or invokes registration in the background.
func (a *app) refreshBox(resume bool) {
	a.health = boxHealth{}
	s, err := a.boxSettings()
	if err != nil || s.IP == "" || s.Offline || a.localOnly {
		if a.client != nil {
			a.signOut()
		}
		return
	}
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Second)
	defer cancel()
	if a.client != nil && !s.sameGrant(a.server) {
		a.signOut()
	}
	if a.client != nil && time.Now().Before(a.client.ExpiresAt) {
		a.probeSession(ctx)
		return
	}
	client, err := box.Connect(ctx, s.IP, s.Port, s.CA, version)
	a.observeBox(client, err)
	if err != nil {
		return
	}
	if resume && !a.signedOut && s.Credential != "" && !s.lockedToken() && a.client == nil {
		token, e := s.systemToken(client.CAHash)
		if e == nil {
			defer clear(token)
			e = a.resume(ctx, client, s, token)
			if e == nil {
				return
			}
			if errors.Is(e, box.ErrUnauthorized) {
				a.discardSaved(s, token, client.CAHash)
			}
		}
		if errors.Is(e, box.ErrUpgrade) {
			a.observeBox(nil, e)
		} else {
			a.health.problem = e
		}
	}
	client.Close()
}

func remaining(t time.Time) string {
	if t.IsZero() {
		return "no expiry"
	}
	d := time.Until(t)
	switch {
	case d <= 0:
		return "expired"
	case d >= 24*time.Hour:
		return t.Local().Format("02 Jan 2006")
	case d < time.Minute:
		return fmt.Sprintf("%ds left", max(1, int(d.Seconds())))
	default:
		return fmt.Sprintf("%dm left", int(d.Minutes()))
	}
}

func (a *app) printBox() {
	s, err := a.boxSettings()
	switch {
	case err != nil:
		field("Box", paint(caution, "Check settings")+"   O → 1")
		return
	case s.Offline:
		field("Box", "Offline only   O → 6  Reconnect")
		return
	case s.IP == "":
		field("Box", "Local only   O → 1  Set up Box")
		return
	case errors.Is(a.health.problem, box.ErrCertificate):
		field("Box", s.endpoint()+"   "+paint(caution, "Check certificate")+"  O → 2")
	case errors.Is(a.health.problem, box.ErrUpgrade):
		field("Box", s.endpoint()+"   "+paint(caution, "Incompatible"))
		field("Action", a.health.problem.Error())
		return
	case a.health.apiVersion == "":
		state := "Not checked"
		if a.health.problem != nil {
			state = "Unreachable"
		}
		field("Box", paint(caution, state)+"   "+s.endpoint()+"   O → 4")
	default:
		field("Box", paint(good, "Online")+"   "+s.endpoint()+"   TLS verified")
		field("Box API", a.health.apiVersion+"   "+paint(good, "Compatible"))
	}
	if c := a.client; c != nil && time.Now().Before(c.ExpiresAt) {
		state := "Session " + remaining(c.ExpiresAt)
		if a.health.apiVersion == "" {
			state = "Session unverified"
		}
		field("Account", paint(bold, c.LoginName)+"   "+c.Scope+"   "+state)
		storage := a.server.tokenStorage()
		if a.server.Credential == "" {
			storage += "   O → K  Save"
		}
		field("App token", storage+"   "+remaining(c.TokenExpiresAt))
	} else if a.client != nil {
		field("Account", "Session expired   O → 6  Reconnect")
	} else if s.lockedToken() {
		field("App token", "Encrypted locally   Locked   O → 6  Unlock")
	} else if a.health.problem != nil && a.health.apiVersion != "" {
		field("Account", paint(caution, "Sign in required")+"   O → 3  Enter token")
	} else if s.Credential != "" {
		field("Account", "Signed out   O → 6  Resume")
	} else {
		field("Account", "Signed out   O → 3  Enter token")
	}
	if !s.LastSync.IsZero() {
		field("Last sync", s.LastSync.Local().Format("02 Jan 2006 15:04"))
	}
}

// diagnostics includes the recovery action at the failed stage. An
// unavailable VPN is not fatal for an authorized LAN connection.
func (a *app) diagnostics() error {
	heading("Connection check")
	a.printVPN()
	s, err := a.boxSettings()
	if err != nil {
		return err
	}
	if s.Offline || s.IP == "" {
		a.printBox()
		return nil
	}
	a.refreshBox(false)
	a.printBox()
	field("Device", box.DeviceName())
	if a.health.problem != nil {
		return a.health.problem
	}
	printCatalog(a.health.apiVersion)
	if a.client == nil || !a.client.ExpiresAt.After(time.Now()) {
		field("Vault", "Locked   Sign in to continue")
	} else if a.client.Scope == "metadata" {
		field("Vault", "Metadata only")
	} else {
		field("Vault", paint(good, "Unlocked")+"   "+a.client.Scope)
	}
	return nil
}

func (a *app) printVPN() {
	path := filepath.Join(a.dir, "sskeys.conf")
	state, err := a.tunnelState(path, true)
	switch {
	case !state.Up && !state.Installed && (err == nil || os.IsNotExist(err)) && vpn.ExternalUp():
		detail := "No saved profile"
		if err == nil {
			detail = "sskeys profile: Disconnected"
		}
		field("WireGuard", paint(good, "External tunnel up")+"   "+detail)
	case os.IsNotExist(err):
		field("WireGuard", "No saved profile   7  Set up")
	case err != nil:
		field("WireGuard", paint(caution, "Unavailable")+"   7  Check profile")
	case a.session != nil:
		field("WireGuard", tunnelSummary(state)+"   Closes on exit")
	default:
		field("WireGuard", tunnelSummary(state))
	}
}

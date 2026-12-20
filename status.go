package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// overview reads the inventory and managed SSH config once per screen. Only
// detailed views check each key file. Opening the menu never asks for sudo.
func (a *app) overview(local bool) (inventory, error) {
	heading("sskeys   /   " + version)
	db, err := a.load()
	if err != nil {
		field("Local keys", paint(caution, "Inventory unavailable"))
	} else {
		hosts := db.hosts(a.dir)
		field("Local keys", fmt.Sprintf("%d active   %d archived", len(hosts), len(db.Keys)-len(hosts)))
		if len(db.Keys) > 0 {
			current, checkErr := sshconfig.Current(filepath.Join(a.home, ".ssh"), hosts)
			switch {
			case checkErr != nil:
				field("OpenSSH", paint(caution, "Check config")+"   "+checkErr.Error())
			case !current:
				field("OpenSSH", paint(caution, "Out of sync")+"   Run sskeys sync")
			default:
				field("OpenSSH", paint(good, "Managed aliases in sync"))
			}
		}
	}
	if local {
		field("WireGuard", "Skipped (--local)")
	} else {
		a.printBox()
		path := filepath.Join(a.dir, "sskeys.conf")
		state, statusErr := a.tunnelState(path, true)
		switch {
		case os.IsNotExist(statusErr):
			field("WireGuard", "No saved profile")
		case statusErr != nil:
			field("WireGuard", paint(caution, "Unavailable")+"   Run sskeys vpn status")
		case a.session != nil:
			field("WireGuard", tunnelSummary(state)+"   Disconnects on exit")
		default:
			field("WireGuard", tunnelSummary(state))
		}
	}
	return db, err
}

// status combines the summary and file checks without repeating the lookup.
func (a *app) status(local bool) error {
	db, err := a.overview(local)
	if err != nil {
		return err
	}
	a.printKeys(db.Keys, false)
	return nil
}

// list checks local files without touching the VPN or OpenSSH configuration.
func (a *app) list() error {
	db, err := a.load()
	if err != nil {
		return err
	}
	heading("Local keys")
	a.printKeys(db.Keys, false)
	return nil
}

// fileState checks file presence and the public fingerprint. It never reads
// private key bytes or contacts a destination to test access.
func (a *app) fileState(k record) string {
	if k.Archived {
		return paint(muted, "archived")
	}
	info, err := os.Lstat(k.host(a.dir).IdentityFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return paint(caution, "check private key")
	}
	if _, err := a.publicLine(k); err != nil {
		return paint(caution, "check public key")
	}
	return paint(good, "files present")
}

// printKeys keeps the entire alias and destination visible. Input fields
// are validated ASCII, so byte lengths are column widths before styling.
func (a *app) printKeys(keys []record, numbered bool) {
	if len(keys) == 0 {
		fmt.Println("\n  Create your first key with sskeys server or sskeys github.")
		return
	}
	aliasWidth, destWidth, prefixWidth := len("ALIAS"), len("DESTINATION"), 0
	for _, k := range keys {
		aliasWidth = max(aliasWidth, len(k.Alias))
		destWidth = max(destWidth, len(k.target()))
	}
	if numbered {
		prefixWidth = len(strconv.Itoa(len(keys))) + 3
	}
	format := "  %s%-*s  %-6s  %-*s  %-10s  %s\n"
	compact := 2+prefixWidth+aliasWidth+6+destWidth+10+17+8 > width()
	fmt.Println()
	if !compact {
		fmt.Printf(format, "", aliasWidth+prefixWidth, "ALIAS", "TYPE", destWidth, "DESTINATION", "CREATED", "LOCAL STATE")
	}
	for i, k := range keys {
		prefix := ""
		if numbered {
			prefix = paint(accent, fmt.Sprintf("%-*s", prefixWidth, "#"+strconv.Itoa(i+1)))
		}
		created := k.Created.Format("2006-01-02")
		state := a.fileState(k)
		if compact {
			fmt.Printf("  %s%s  %s\n    %s   %s\n    %s\n", prefix, paint(bold, k.Alias), state, k.Purpose, created, k.target())
		} else {
			fmt.Printf(format, prefix, aliasWidth, k.Alias, k.Purpose, destWidth, k.target(), created, state)
		}
	}
}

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
	masthead()
	db, err := a.load()
	if err != nil {
		field("Local keys", paint(caution, "Inventory unavailable"))
	} else {
		hosts := db.hosts(a.dir)
		active := 0
		for _, k := range db.Keys {
			if !k.Archived {
				active++
			}
		}
		field("Local keys", fmt.Sprintf("%d active   %d archived", active, len(db.Keys)-active))
		if len(db.Keys) > 0 {
			if checks, err := a.loadChecks(); err != nil {
				field("Access", "Cannot read check history")
			} else {
				verified, pending, other := 0, 0, 0
				for _, k := range db.allTargets() {
					if k.Archived || k.Purpose == "local" {
						continue
					}
					item := checks.last(db, k)
					switch {
					case item.Status == "" || !item.fresh():
						pending++
					case item.Status == "verified":
						verified++
					default:
						other++
					}
				}
				if verified+pending+other > 0 {
					field("Access", fmt.Sprintf("%d verified   %d to check   %d need attention", verified, pending, other))
				}
			}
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
		a.printNetwork(false)
		a.printBox()
	}
	return db, err
}

// status combines the summary and file checks without repeating the lookup.
func (a *app) status(local bool) error {
	if !local {
		a.refreshBox(false)
	}
	db, err := a.overview(local)
	if err != nil {
		return err
	}
	a.printKeys(db, db.allTargets(), false)
	return nil
}

// list checks local files without touching the VPN or OpenSSH configuration.
func (a *app) list() error {
	db, err := a.load()
	if err != nil {
		return err
	}
	heading("Local keys")
	a.printKeys(db, db.allTargets(), false)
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
func (a *app) printKeys(db inventory, keys []record, numbered bool) {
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
	format := "  %s%-*s  %-7s  %-*s  %-10s  %s\n"
	compact := 2+prefixWidth+aliasWidth+7+destWidth+10+34+8 > width()
	fmt.Println()
	if !compact {
		fmt.Printf(format, "", aliasWidth+prefixWidth, "ALIAS", "TYPE", destWidth, "DESTINATION", "CREATED", "FILES / ACCESS")
	}
	checks, _ := a.loadChecks()
	for i, k := range keys {
		prefix := ""
		if numbered {
			prefix = paint(accent, fmt.Sprintf("%-*s", prefixWidth, "#"+strconv.Itoa(i+1)))
		}
		created := k.Created.Format("2006-01-02")
		state := a.fileState(k)
		if k.Unmanaged {
			state += "   External config"
		}
		if k.Fallback {
			state += "   SSH default"
		}
		if k.Sync != "" {
			state += "   " + k.policyLabel()
		}
		if !k.Archived && k.Purpose != "local" {
			state += "   " + checks.label(db, k)
		}
		kind := k.Purpose
		if kind == "github-account" {
			kind = "account"
		}
		if compact {
			fmt.Printf("  %s%s  %s\n    %s   %s\n    %s\n", prefix, paint(bold, k.Alias), state, kind, created, k.target())
		} else {
			fmt.Printf(format, prefix, aliasWidth, k.Alias, kind, destWidth, k.target(), created, state)
		}
	}
}

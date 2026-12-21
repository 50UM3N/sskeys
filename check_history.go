package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/50UM3N/sskeys/internal/private"
)

// Check history stays with this installation. Public metadata and backups
// never carry verification authority from another device.
type checkEntry struct {
	Target    string
	Status    string
	CheckedAt time.Time
}
type checkBook struct {
	Startup bool
	History map[string][]checkEntry
}

const checkLife = 7 * 24 * time.Hour

var checkLabels = map[string]string{"verified": "Verified", "unverified": "Unverified", "host-changed": "Host key changed", "denied": "Access denied", "mismatch": "Identity mismatch", "unreachable": "Unreachable"}

func (a *app) loadChecks() (checkBook, error) {
	b := checkBook{History: map[string][]checkEntry{}}
	raw, err := private.Read(filepath.Join(a.dir, "checks.json"))
	if os.IsNotExist(err) {
		return b, nil
	}
	if err != nil {
		return checkBook{}, err
	}
	if json.Unmarshal(raw, &b) != nil || b.History == nil {
		return checkBook{}, errors.New("cannot read checks.json")
	}
	for _, items := range b.History {
		for _, item := range items {
			if checkLabels[item.Status] == "" || item.CheckedAt.IsZero() {
				return checkBook{}, errors.New("invalid check history")
			}
		}
	}
	return b, nil
}

func (a *app) changeChecks(change func(*checkBook)) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	b, err := a.loadChecks()
	if err != nil {
		return err
	}
	change(&b)
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return errors.New("local check history is full")
	}
	return private.Write(filepath.Join(a.dir, "checks.json"), raw)
}

func (a *app) recordCheck(k record, target, status string, at time.Time) error {
	if target == "" {
		return errors.New("cannot record a check without a complete route")
	}
	return a.changeChecks(func(b *checkBook) {
		items := b.History[k.checkID()]
		if len(items) == 0 {
			for _, old := range b.History[k.Fingerprint] {
				if old.Target == target {
					items = append(items, old)
				}
			}
		}
		entry := checkEntry{target, status, at.UTC().Truncate(time.Millisecond)}
		b.History[k.checkID()] = append([]checkEntry{entry}, items[:min(len(items), 19)]...)
	})
}

func (k record) checkID() string { return k.Fingerprint + ":" + k.Alias }

// Legacy history used one fingerprint per key. Only a matching route can
// promote an old observation to a current verification.
func (b checkBook) historyFor(k record) []checkEntry {
	if list, ok := b.History[k.checkID()]; ok {
		return list
	}
	return b.History[k.Fingerprint]
}

func (b checkBook) last(db inventory, k record) checkEntry {
	items := b.historyFor(k)
	if len(items) > 0 && items[0].Target != "" && items[0].Target == db.checkTarget(k) {
		return items[0]
	}
	return checkEntry{}
}
func (c checkEntry) fresh() bool {
	age := time.Since(c.CheckedAt)
	return age >= 0 && age < checkLife
}
func (b checkBook) label(db inventory, k record) string {
	c := b.last(db, k)
	if c.Status == "" || c.Status == "unverified" {
		return "Unverified"
	}
	if !c.fresh() {
		return "Check expired"
	}
	return checkLabels[c.Status]
}

func (a *app) checkMenu() error {
	b, err := a.loadChecks()
	if err != nil {
		return err
	}
	heading("Access verification")
	fmt.Println("  Checks run here. Back up or sync to share results with Box.")
	toggle := "Enable startup checks"
	if b.Startup {
		toggle = "Disable startup checks"
	}
	items := []menuAction{
		{"1", "verify", "Verify one key"},
		{"2", "all", "Verify all keys"},
		{"3", "repo", "Test account repository"},
		{"4", "history", "Check history"},
		{"5", "toggle", toggle},
		{"C", "copy", "Copy connection command"},
		{"P", "public", "Copy public key"},
	}
	choice, err := a.menuChoice([]commandGroup{{title: "Checks", items: items}}, false)
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		return a.chooseKey(items[0])
	case "3":
		return a.chooseKey(items[2])
	case "C", "c":
		return a.chooseKey(items[5])
	case "P", "p":
		return a.chooseKey(items[6])
	case "2":
		return a.verifyCommand("--all", "")
	case "4":
		db, err := a.load()
		if err != nil {
			return err
		}
		count := 0
		for _, k := range db.allTargets() {
			for _, item := range b.historyFor(k) {
				if b.History[k.checkID()] == nil && item.Target != db.checkTarget(k) {
					continue
				}
				label := checkLabels[item.Status]
				if item.Target != db.checkTarget(k) {
					label += " (previous settings)"
				}
				field(k.Alias, item.CheckedAt.Local().Format("2006-01-02 15:04:05")+"   "+label)
				count++
			}
		}
		if count == 0 {
			fmt.Println("  No checks yet. Choose Verify one key to get started.")
		}
	case "5":
		if !b.Startup {
			fmt.Println("  Recheck expired results on startup. Skip new hosts and locked keys.")
			yes, err := a.confirm("Allow sskeys to contact previously checked destinations?")
			if err != nil || !yes {
				return err
			}
		}
		return a.changeChecks(func(book *checkBook) { book.Startup = !b.Startup })
	}
	return nil
}

// startChecks refreshes previously selected destinations only. A restored
// target must have been verified locally first. No persistent worker runs.
func (a *app) startChecks() {
	prefs, err := a.boxSettings()
	if err != nil || prefs.Offline || a.localOnly {
		return
	}
	b, err := a.loadChecks()
	if err != nil || !b.Startup {
		return
	}
	db, err := a.load()
	if err != nil {
		return
	}
	run := *a
	ctx, cancel := context.WithTimeout(a.ctx, 4*time.Second)
	defer cancel()
	run.ctx = ctx
	for _, k := range db.allTargets() {
		if ctx.Err() != nil {
			return
		}
		c := b.last(db, k)
		if k.Archived || k.Purpose == "local" || c.Status == "" || c.fresh() {
			continue
		}
		err := run.verifyOne(db, k, nil, "", false)
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				fmt.Println("  Startup check paused. Choose V to finish checking access.")
			}
			return
		}
		if err != nil {
			field(k.Alias, err.Error())
		}
	}
}

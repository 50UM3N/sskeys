package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
)

// syncImported restricts the review to the identities confirmed during
// discovery. Never treat a cancelled import as permission for a full backup.
func (a *app) syncImported(fingerprints []string) (err error) {
	if a.localOnly || len(fingerprints) == 0 {
		return nil
	}
	only := map[string]bool{}
	for _, fp := range fingerprints {
		only[fp] = true
	}
	if err = a.connectBox(false); err != nil {
		return err
	}
	defer func() { a.dropEndedSession(err) }()
	if a.client.Scope != "backup" && a.client.Scope != "full" {
		return box.ErrScope
	}
	return a.transfer("backup", only, nil)
}

func printLinked(k record) {
	for _, d := range k.Destinations {
		field("Linked", describe(k.project(d)))
	}
}

// Per-key exclusion precedes even the comparison of private files. The
// picker narrows the planned set and the final preview authorizes the writes.
func (a *app) chooseTransfers(steps []syncStep) ([]syncStep, error) {
	var rows []string
	var choices []int
	for i, s := range steps {
		if s.action == unchanged && len(s.reports) == 0 {
			continue
		}
		k := s.local
		if k.File == "" {
			k = fromBox(s.remote)
		}
		if k.Sync == syncAsk {
			ok, err := a.confirm("Include " + k.Alias + " and its linked destinations in this review?")
			if err != nil {
				return nil, err
			}
			if !ok {
				steps[i].action = skipKey
				continue
			}
		}
		choices = append(choices, i)
		action := s.action
		if action == unchanged {
			action = "Report"
		}
		row := action + "   " + describe(k)
		if len(k.Destinations) > 0 {
			row += fmt.Sprintf("   +%d linked", len(k.Destinations))
		}
		rows = append(rows, row)
	}
	if a.selectBoxKeys && len(rows) > 0 || a.tty && len(rows) > 1 {
		picked, err := a.selectRows("Choose keys for this transfer", rows)
		if err != nil {
			return nil, err
		}
		for n, i := range choices {
			if !picked[n] {
				steps[i].action = skipKey
			}
		}
	}
	for i := range steps {
		s := &steps[i]
		if (!a.tty && !a.selectBoxKeys) || s.action != restoreKey || s.local.File != "" || len(s.remote.Destinations) == 0 {
			continue
		}
		k := fromBox(s.remote)
		yes, err := a.confirm("Restore only some destinations of " + k.Alias + "? The partial copy will stay local.")
		if err != nil {
			return nil, err
		}
		if !yes {
			continue
		}
		var labels []string
		for _, t := range k.targets() {
			labels = append(labels, describe(t))
		}
		picked, err := a.selectRows("Choose aliases for "+k.Alias, labels)
		if err != nil {
			return nil, err
		}
		var selected []record
		for n, t := range k.targets() {
			if picked[n] {
				selected = append(selected, t)
			}
		}
		if len(selected) == len(labels) {
			continue
		}
		if len(selected) == 0 {
			return nil, errCancelled
		}
		subset := selected[0]
		for _, t := range selected[1:] {
			subset.Destinations = append(subset.Destinations, t.destination())
		}
		for _, t := range selected {
			if t.Jump != "" && k.hasAlias(t.Jump) && !subset.hasAlias(t.Jump) {
				return nil, fmt.Errorf("also select jump host %s", t.Jump)
			}
		}
		s.remote = toBox(subset, s.remote.PublicKey, s.remote)
		s.partial = true
	}
	return steps, nil
}

type targetReport struct {
	alias string
	checkEntry
}

func (r targetReport) stamp() string { return r.Target + " " + r.CheckedAt.Format(time.RFC3339Nano) }

func pendingReports(db inventory, k record, checks checkBook, mark syncMark, remote box.Key) []targetReport {
	var out []targetReport
	for _, t := range k.targets() {
		item := checks.last(db, t)
		if !item.fresh() || item.Status == "unverified" {
			continue
		}
		r := targetReport{t.Alias, item}
		if mark.ID == remote.ID && mark.ID != "" && mark.VaultID == remote.VaultID &&
			(mark.Reports[t.Alias] == r.stamp() || t.Alias == k.Alias && item.CheckedAt.Format(time.RFC3339Nano) == mark.Reported) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Check each destination again after restoring other keys in the batch. A
// changed jump route cannot inherit a successful check from an older route.
func (a *app) sendReports(db inventory, k record, mark *syncMark, version int, reports []targetReport) error {
	if mark.Reports == nil {
		mark.Reports = make(map[string]string)
	}
	for alias := range mark.Reports {
		if !k.hasAlias(alias) {
			delete(mark.Reports, alias)
		}
	}
	var failure error
	for _, r := range reports {
		if r.Target != db.checkTarget(k.at(r.alias)) {
			return errors.New("destination changed, verify again")
		}
		err := a.client.Report(a.ctx, mark.ID, version, k.Fingerprint, r.alias, r.Status, r.CheckedAt)
		if err != nil {
			failure = fmt.Errorf("check not shared for %s: %w", r.alias, err)
			if errors.Is(err, box.ErrUnauthorized) || errors.Is(err, box.ErrUpgrade) || a.ctx.Err() != nil {
				return failure
			}
			if errors.Is(err, box.ErrConflict) {
				mark.Reports[r.alias] = r.stamp()
				fmt.Fprintln(os.Stderr, "  Newer check or changed destination for", r.alias, ". Review and verify again.")
			} else {
				fmt.Fprintln(os.Stderr, failure)
			}
			continue
		}
		mark.Reports[r.alias] = r.stamp()
		field("Reported", r.alias)
	}
	return failure
}

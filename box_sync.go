package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
)

// A step is keyed by the public fingerprint, never by a reusable SSH alias.
// The two sides of a conflict stay separate until the operator chooses.
type syncStep struct {
	reports       []targetReport
	local         record
	remote        box.Key
	fileHash      string
	action        string
	replaceSecret bool
	jumps         map[string]string
	partial       bool
}

// orderRestores installs a managed jump host before its dependents. An
// alias collision must never reroute an identity through a different key.
func orderRestores(steps []syncStep, rows []box.Key) ([]syncStep, error) {
	byName := map[string][]string{}
	for _, r := range rows {
		if r.HasVault && r.Status != "archived" {
			for _, target := range fromBox(r).targets() {
				name := strings.ToLower(target.Alias)
				byName[name] = append(byName[name], r.Fingerprint)
			}
		}
	}
	index := map[string]int{}
	for i, s := range steps {
		if s.action == restoreKey {
			index[s.remote.Fingerprint] = i
		}
	}
	out := make([]syncStep, 0, len(steps))
	visiting, done := map[int]bool{}, map[int]bool{}
	var add func(int) error
	add = func(i int) error {
		if done[i] {
			return nil
		}
		if visiting[i] {
			return errors.New("Box contains a cycle in the jump hosts")
		}
		visiting[i] = true
		s := steps[i]
		if s.action == restoreKey && s.remote.Status != "archived" {
			s.jumps = make(map[string]string)
			for _, target := range fromBox(s.remote).targets() {
				if target.Jump == "" {
					continue
				}
				ids := byName[strings.ToLower(target.Jump)]
				if len(ids) > 1 {
					return fmt.Errorf("more than one Box key matches jump host %s, review its alias", target.Jump)
				}
				if len(ids) == 1 {
					if ids[0] == s.remote.Fingerprint {
						if !fromBox(s.remote).hasAlias(target.Jump) {
							return fmt.Errorf("include jump alias %s in this restore", target.Jump)
						}
						continue
					}
					s.jumps[target.Jump] = ids[0]
					if next, ok := index[ids[0]]; ok {
						if err := add(next); err != nil {
							return err
						}
					}
				}
			}
		}
		out = append(out, s)
		done[i] = true
		return nil
	}
	for i := range steps {
		if err := add(i); err != nil {
			return nil, err
		}
	}
	return out, nil
}

const (
	uploadKey  = "Upload"
	restoreKey = "Restore"
	reviewKey  = "Review"
	unchanged  = "In sync"
	skipKey    = "Skip"
)

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// settingsHash includes only fields that round trip to the portable SSH
// inventory. An installation confirmation or VPN timer is local to Box.
func settingsHash(k record) string {
	k.Default = false
	k.Sync, k.DefaultAlias, k.Fallback, k.Unmanaged = "", "", false, false
	k.Created = time.Time{}
	k.File = ""
	data, _ := json.Marshal(k)
	return digest(data)
}

func fromBox(r box.Key) record {
	k := record{Alias: r.Alias, Purpose: r.Purpose, Fingerprint: r.Fingerprint, Host: r.Host, User: r.User, Port: r.Port,
		Jump: r.ProxyJump, Repo: r.Repository, Write: r.WriteAccessRequested, Archived: r.Status == "archived"}
	if k.Purpose == "github" {
		k.Host, k.User, k.Port = "github.com", "git", 22
	}
	for _, item := range r.Destinations {
		d := destination{Alias: item.Alias, Purpose: item.Purpose, Host: item.Host, User: item.User, Port: item.Port, Jump: item.ProxyJump, Repo: item.Repository, Write: item.Write != nil && *item.Write}
		if d.Purpose == "github" {
			d.Host, d.User, d.Port = "github.com", "git", 22
		}
		k.Destinations = append(k.Destinations, d)
	}
	return k
}

func toBox(k record, public string, prior box.Key) box.Key {
	r := box.Key{ID: prior.ID, Version: prior.Version, Alias: k.Alias, Purpose: k.Purpose, PublicKey: public, Fingerprint: k.Fingerprint,
		Status: "pending", VaultID: prior.VaultID, HasVault: prior.HasVault}
	if k.Archived {
		r.Status = "archived"
	}
	if k.Purpose == "github" {
		r.Repository, r.WriteAccessRequested = k.Repo, k.Write
	} else {
		r.Host, r.Port, r.User, r.ProxyJump = k.Host, k.Port, k.User, k.Jump
	}
	r.Destinations = make([]box.Destination, 0, len(k.Destinations))
	for _, d := range k.Destinations {
		item := box.Destination{Alias: d.Alias, Purpose: d.Purpose}
		if d.Purpose == "github" {
			item.Repository, item.Write = d.Repo, &d.Write
		} else {
			item.Host, item.User, item.Port, item.ProxyJump = d.Host, d.User, d.Port, d.Jump
		}
		r.Destinations = append(r.Destinations, item)
	}
	return r
}

func describe(k record) string {
	text := k.Alias + "   " + k.target()
	if k.Archived {
		text += "   [archived]"
	}
	return text
}

// compare uses the last common metadata and private-file digest. The opaque
// vault ID changes only on secret writes. Unknown ancestry requires review.
func compare(step syncStep, mark syncMark, mode string) syncStep {
	l, r := step.local, step.remote
	remote := settingsHash(fromBox(r))
	local := settingsHash(l)
	known := r.ID != "" && r.ID == mark.ID
	step.replaceSecret = !known || !r.HasVault || step.fileHash != mark.File || r.VaultID != mark.VaultID
	switch {
	case r.ID == "":
		step.action = uploadKey
	case l.File == "":
		step.action = restoreKey
	case !r.HasVault && local == remote:
		step.action = uploadKey
	case !step.replaceSecret && local == remote:
		step.action = unchanged
	case !known || !r.HasVault:
		step.action = reviewKey
	default:
		localChanged := local != mark.Metadata || step.fileHash != mark.File
		remoteChanged := remote != mark.Metadata || r.VaultID != mark.VaultID
		switch {
		case localChanged && !remoteChanged && mode != "restore":
			step.action = uploadKey
		case remoteChanged && !localChanged && mode != "backup":
			step.action = restoreKey
		default:
			step.action = reviewKey
		}
	}
	return step
}

func (a *app) privateHash(k record) (string, error) {
	raw, err := private.Read(k.host(a.dir).IdentityFile)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return digest(raw), nil
}

// planTransfer includes archived keys, filters other people's public-only
// rows from recovery, and never assumes equal aliases mean equal identities.
func (a *app) planTransfer(db inventory, rows []box.Key, mode string, only map[string]bool) ([]syncStep, error) {
	byID := make(map[string]box.Key, len(rows))
	for _, r := range rows {
		byID[r.Fingerprint] = r
	}
	seen := map[string]bool{}
	var steps []syncStep
	for _, l := range db.Keys {
		if only != nil && !only[l.Fingerprint] {
			continue
		}
		if seen[l.Fingerprint] {
			return nil, errors.New("duplicate SSH fingerprint in local inventory")
		}
		seen[l.Fingerprint] = true
		if l.Sync == syncLocal {
			field("Local only", l.Alias+"   Excluded from sync")
			continue
		}
		r := byID[l.Fingerprint]
		if mode == "restore" && !r.HasVault {
			continue
		}
		hash, err := a.privateHash(l)
		if err != nil {
			return nil, err
		}
		step := compare(syncStep{local: l, remote: r, fileHash: hash}, a.server.Marks[l.Fingerprint], mode)
		if _, err := a.publicLine(l); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("check %s before syncing: %w", l.Alias, err)
		} else if r.HasVault && (hash == "" || err != nil) {
			step.action = reviewKey
			if mode == "restore" && settingsHash(l) == settingsHash(fromBox(r)) {
				step.action = restoreKey
			}
		}
		steps = append(steps, step)
	}
	if mode != "backup" && only == nil {
		for _, r := range rows {
			if !r.HasVault || seen[r.Fingerprint] {
				continue
			}
			steps = append(steps, syncStep{remote: r, action: restoreKey, replaceSecret: true})
		}
	}
	return steps, nil
}

// A standalone identity still has an alias but no destination. Compare
// actual targets so even a first or last server gets an explicit warning.
func warnDestinationChanges(choice, location string, before, after record) {
	for _, current := range before.targets() {
		if current.Purpose == "local" {
			continue
		}
		next := after.at(current.Alias)
		var action string
		switch {
		case next.Purpose == "" || next.Purpose == "local":
			action = "removes"
		case next.destination() != current.destination():
			action = "replaces the settings for"
		default:
			continue
		}
		message := fmt.Sprintf("Keep %s %s the %s destination %s.", choice, action, location, current.Alias)
		field("Warning", paint(caution, message))
	}
}

// resolve shows both versions before any mutation. A blank answer always
// leaves the item alone. The later summary confirms the whole operation.
func (a *app) resolve(s syncStep, left, right string) (string, error) {
	heading("Review differences")
	field("Fingerprint", s.local.Fingerprint)
	field(left, describe(s.local))
	printLinked(s.local)
	remote := fromBox(s.remote)
	field(right, describe(remote))
	printLinked(remote)
	if len(s.local.Destinations) > 0 || len(remote.Destinations) > 0 {
		fmt.Println("  The chosen side supplies the entire destination list.")
	}
	if s.replaceSecret {
		if s.remote.HasVault {
			fmt.Println("  The key files or saved passphrases may differ. The selected copy wins.")
		} else {
			fmt.Println("  This account has no private copy on the destination.")
		}
	}
	allowLocal := left == "Source" || a.client.Scope != "restore"
	allowBox := left == "Source" || (a.client.Scope != "backup" && s.remote.HasVault)
	if allowLocal {
		warnDestinationChanges(left, "Box", remote, s.local)
	}
	// During migration Keep Destination skips a copy and leaves both sides intact.
	if allowBox && left != "Source" {
		warnDestinationChanges(right, "local", s.local, remote)
	}
	for {
		if allowLocal {
			fmt.Printf("  1  Keep %s  ", left)
		}
		if allowBox {
			fmt.Printf("  2  Keep %s  ", right)
		}
		fmt.Println("  3  Review details    4  Skip")
		choice, err := a.ask("Choose", "4")
		if err != nil {
			return "", err
		}
		switch choice {
		case "1":
			if allowLocal {
				return uploadKey, nil
			}
			return "", box.ErrScope
		case "2":
			if allowBox {
				return restoreKey, nil
			}
			return "", box.ErrScope
		case "3":
			for _, side := range []struct {
				label string
				key   record
			}{{left, s.local}, {right, fromBox(s.remote)}} {
				k := side.key
				field(side.label, k.Alias+"   "+k.Purpose)
				field("Target", k.target())
				field("Archived", fmt.Sprint(k.Archived))
			}
			field("Box version", fmt.Sprint(s.remote.Version))
		case "4":
			return skipKey, nil
		default:
			fmt.Println("  Choose one of the listed numbers.")
		}
	}
}

func (a *app) preview(steps []syncStep) (bool, error) {
	heading("Review changes")
	if len(steps) == 0 {
		fmt.Println("  No matching keys. Restore includes only this account's Box vault.")
		return false, nil
	}
	var uploads, restores, skipped, reports int
	for i := range steps {
		s := &steps[i]
		if s.action == reviewKey {
			action, err := a.resolve(*s, "Local", "Box")
			if err != nil {
				return false, err
			}
			if action == restoreKey && !s.remote.HasVault {
				action = skipKey
			}
			s.action = action
		}
		k := s.local
		switch s.action {
		case uploadKey:
			uploads++
		case restoreKey:
			restores++
			k = fromBox(s.remote)
		default:
			skipped++
			if k.File == "" {
				k = fromBox(s.remote)
			}
		}
		field(s.action, describe(k))
		printLinked(k)
		if s.action == uploadKey || s.action == unchanged {
			for _, report := range s.reports {
				field("Report", report.alias+"   "+checkLabels[report.Status]+"   "+report.CheckedAt.Local().Format(time.RFC3339))
				reports++
			}
		}
		if s.action == restoreKey {
			field("Fingerprint", k.Fingerprint)
		}
	}
	fmt.Printf("\n  %d upload   %d restore   %d unchanged or skipped\n", uploads, restores, skipped)
	if reports > 0 {
		fmt.Printf("  Share %d device check(s) with Box. Backup and access are independent.\n", reports)
	}
	if uploads+restores+reports == 0 {
		return false, nil
	}
	if uploads > 0 {
		fmt.Println("  Destinations are shared in Box. Your private files and SSH passphrases")
		fmt.Println("  are encrypted together for your account. Unprotected keys have no passphrase.")
	}
	if restores > 0 {
		fmt.Println("  Verify each destination and fingerprint before applying these SSH settings.")
	}
	return a.confirm("Apply these changes?")
}

// transfer keeps the inventory stable through preview. Each completed item
// gets a new checkpoint. Errors preserve successful work for a later retry.
func (a *app) transfer(mode string, only map[string]bool, knownPass []byte) (result error) {
	rows, err := a.client.List(a.ctx)
	if err != nil {
		return err
	}
	lock, err := a.lock()
	if err != nil {
		return err
	}
	var restored []record
	var db inventory
	defer func() {
		lock.Close()
		if !a.tty || len(restored) == 0 || a.ctx.Err() != nil {
			return
		}
		ok, err := a.confirm(fmt.Sprintf("Verify %d restored destination(s) on this machine?", len(restored)))
		if err == nil && ok {
			for _, k := range restored {
				if err := a.verifyOne(db, k, nil, "", true); err != nil {
					if errors.Is(err, errCancelled) || a.ctx.Err() != nil {
						break
					}
					fmt.Fprintln(os.Stderr, err)
				}
			}
			fmt.Println("  Use Box sync to share these checks.")
		}
	}()
	current, err := a.boxSettings()
	if err != nil {
		return err
	}
	if current.Offline || !a.server.sameGrant(current) {
		return errors.New("Box preferences changed, sign in again")
	}
	a.server = current
	db, err = a.load()
	if err != nil {
		return err
	}
	steps, err := a.planTransfer(db, rows, mode, only)
	if err != nil {
		return err
	}
	if mode != "restore" && (a.client.Scope == "backup" || a.client.Scope == "full") {
		checks, readErr := a.loadChecks()
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "  Skipping checks:", readErr)
		}
		for i := range steps {
			k := steps[i].local
			if k.File == "" || k.Archived || k.Purpose == "local" {
				continue
			}
			steps[i].reports = pendingReports(db, k, checks, a.server.Marks[k.Fingerprint], steps[i].remote)
		}
	}
	if only == nil {
		steps, err = a.chooseTransfers(steps)
		if err != nil {
			return err
		}
	}
	ok, err := a.preview(steps)
	if err != nil || !ok {
		return err
	}
	if err := a.client.CheckCompatibility(a.ctx); err != nil {
		return err
	}
	steps, err = orderRestores(steps, rows)
	if err != nil {
		return err
	}
	if a.server.Marks == nil {
		a.server.Marks = make(map[string]syncMark)
	}
	var failure error
	complete := 0
	dirty := false
	defer func() {
		if complete > 0 || dirty {
			a.server.LastSync = time.Now().UTC()
			if err := a.writeBox(a.server); err != nil {
				result = errors.Join(result, fmt.Errorf("could not save sync state for completed keys: %w", err))
			}
		}
	}()
	for _, s := range steps {
		if a.ctx.Err() != nil {
			return a.ctx.Err()
		}
		var k record
		var mark syncMark
		version := s.remote.Version
		switch s.action {
		case unchanged:
			if len(s.reports) == 0 {
				continue
			}
			k = s.local
			mark = a.server.Marks[k.Fingerprint]
			err = nil
		case uploadKey:
			k = s.local
			mark, err = a.pushKey(s, knownPass)
			version++
		case restoreKey:
			k = fromBox(s.remote)
			mark, err = a.pullKey(&db, s)
		default:
			continue
		}
		if err != nil {
			if errors.Is(err, box.ErrUpgrade) || errors.Is(err, box.ErrUnauthorized) || errors.Is(err, io.EOF) || errors.Is(err, errCancelled) {
				return err
			}
			fmt.Fprintf(os.Stderr, "  %s   %s\n", k.Alias, err)
			failure = errors.New("some keys still need attention, compare again before retrying")
			continue
		}
		if s.action == restoreKey && !k.Archived && k.Purpose != "local" {
			for _, local := range db.Keys {
				if local.Fingerprint == k.Fingerprint {
					restored = append(restored, local.targets()...)
					break
				}
			}
		}
		if s.action != unchanged {
			field("Saved", k.Alias)
		}
		previous := a.server.Marks[k.Fingerprint]
		if previous.ID == mark.ID && previous.VaultID == mark.VaultID {
			mark.Reported = previous.Reported
			mark.Reports = previous.Reports
		}
		if s.action != restoreKey && len(s.reports) > 0 {
			if err := a.sendReports(db, k, &mark, version, s.reports); err != nil {
				a.server.Marks[k.Fingerprint] = mark
				dirty = true
				if errors.Is(err, box.ErrUpgrade) || errors.Is(err, box.ErrUnauthorized) || a.ctx.Err() != nil {
					return err
				}
				failure = errors.New("some checks were not shared, saved keys are safe")
				if s.action == unchanged {
					continue
				}
			}
		}
		a.server.Marks[k.Fingerprint] = mark
		complete++
	}
	fmt.Printf("  %d completed.\n", complete)
	return failure
}

// pushKey sends a new encrypted file only for a new or changed private
// copy. A simple destination edit does not require the SSH passphrase.
func (a *app) pushKey(s syncStep, pass []byte) (syncMark, error) {
	k := s.local
	public, err := a.publicLine(k)
	if err != nil {
		return syncMark{}, err
	}
	r := toBox(k, strings.TrimSuffix(public, " sskeys-"+k.Alias), s.remote)
	if s.fileHash == "" {
		return syncMark{}, errors.New("missing local private key")
	}
	var secret *box.Secret
	if s.replaceSecret {
		encrypted, err := a.encryptLocal(s, pass)
		if err != nil {
			return syncMark{}, err
		}
		secret = &encrypted
	}
	id, _, vaultID, err := a.client.Save(a.ctx, r, secret)
	if err != nil {
		return syncMark{}, err
	}
	return syncMark{ID: id, VaultID: vaultID, Metadata: settingsHash(k), File: s.fileHash}, nil
}

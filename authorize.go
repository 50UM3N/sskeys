package main

import (
	"errors"
	"fmt"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/50UM3N/sskeys/internal/authorized"
	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// authorizeServer edits only the calling account's conventional per-user
// file. The host's SSH daemon may use a different file or additional policy.
func (a *app) authorizeServer(action string) (result error) {
	heading("Authorize this server")
	account, err := user.Current()
	if err != nil {
		return errors.New("cannot identify the current account")
	}
	login := account.Username
	if runtime.GOOS == "windows" {
		if _, short, ok := strings.Cut(login, "\\"); ok {
			login = short
		}
	}
	field("Account", strconv.Quote(account.Username))
	field("Server", box.DeviceName())
	field("File", strconv.Quote(a.home)+"  →  .ssh/authorized_keys")
	if runtime.GOOS == "windows" {
		fmt.Println("  Windows may use a separate administrator file. This action only manages the user file.")
	}
	if action == "" {
		items := []menuAction{
			{"1", "box", "Choose from Box"},
			{"2", "paste", "Paste a public key"},
			{"3", "list", "List authorized keys"},
			{"4", "remove", "Remove one entry"},
			{"0", "back", "Back"},
		}
		if a.localOnly {
			items = items[1:]
		}
		choice, err := a.menuChoice([]commandGroup{{"Server access", items}}, false)
		if err != nil || choice == "" || strings.EqualFold(choice, "q") {
			return err
		}
		for _, item := range items {
			if item.key == choice || strings.EqualFold(item.command, choice) {
				action = item.command
				break
			}
		}
		if action == "back" {
			return nil
		}
	}
	if action == "box" && a.localOnly {
		return errors.New("Box is disabled for this session")
	}
	switch action {
	case "box", "paste", "list", "remove":
	default:
		return errors.New("choose box, paste, list or remove")
	}
	snapshot, err := authorized.Read(a.home)
	if err != nil {
		return err
	}
	if action == "list" || action == "remove" {
		return a.reviewAuthorized(snapshot, action == "remove")
	}
	var selected box.PublicKey
	var pub ssh.PublicKey
	if action == "box" {
		fmt.Println("  Choose Public keys only for this server in Box Security. Check the fingerprint against the connecting device.")
		if err = a.connectBox(false); err != nil {
			return err
		}
		defer func() { a.dropEndedSession(result) }()
		selected, err = a.choosePublicKey()
		if err != nil {
			return err
		}
		pub, err = authorized.Public([]byte(selected.PublicKey))
	} else {
		fmt.Println("  Paste one public line without options. Type END on its own line. Comments are discarded.")
		data, e := a.secret("Public key (hidden)", true)
		if e != nil {
			return e
		}
		pub, err = authorized.Public(data)
		clear(data)
	}
	if err != nil {
		return err
	}
	field("Key type", pub.Type())
	field("Fingerprint", ssh.FingerprintSHA256(pub))
	match, err := snapshot.Match(pub)
	if err != nil {
		return err
	}
	if match != nil {
		fmt.Printf("  Key already present on line %d. No changes made.\n", match.Line)
		if match.Restricted {
			fmt.Println("  Existing key options are preserved. Review them before relying on this login.")
		}
	} else {
		fmt.Println("  This grants login to whoever holds the matching private key, subject to the SSH server's policy.")
		ok, err := a.confirm("Append this public key for " + strconv.Quote(account.Username) + "?")
		if err != nil || !ok {
			return err
		}
		if action == "box" {
			if err = a.checkPublicKey(selected); err != nil {
				return err
			}
		}
		if err = a.updateAuthorized(func() error { return snapshot.Add(pub) }); err != nil {
			return err
		}
		fmt.Println("  Public key added to authorized_keys.")
	}
	fmt.Println("  Keep this session open. Verify login from the device holding the private key.")
	if action == "box" {
		return a.offerServerRegistration(selected, login)
	}
	return nil
}

// Only the metadata needed for this picker is requested. The public scope
// cannot obtain private files, session vault material or other destinations.
func (a *app) choosePublicKey() (box.PublicKey, error) {
	var none box.PublicKey
	if a.client.Scope != "public" && a.client.Scope != "full" {
		return none, fmt.Errorf("%w. Use a Public keys only token in O → 3", box.ErrScope)
	}
	keys, err := a.client.PublicKeys(a.ctx)
	if err != nil {
		return none, err
	}
	if len(keys) == 0 {
		return none, errors.New("Box has no active public keys")
	}
	heading("Public keys on " + a.server.endpoint())
	for i, k := range keys {
		fmt.Printf("  %d  %s\n     %s\n", i+1, strconv.Quote(k.Name), k.Fingerprint)
	}
	value, err := a.ask("Key number (Enter to cancel)", "")
	if err != nil {
		return none, err
	}
	if value == "" {
		return none, errCancelled
	}
	index, err := strconv.Atoi(value)
	if err != nil || index < 1 || index > len(keys) {
		return none, errors.New("choose a listed key number")
	}
	k := keys[index-1]
	field("Selected", strconv.Quote(k.Name))
	return k, nil
}

// Revalidate the exact selected public record after confirmation. Signing
// out, archiving or replacing a public record during review aborts the add.
func (a *app) checkPublicKey(key box.PublicKey) error {
	current, err := a.boxSettings()
	if err != nil || current.Offline || !current.sameGrant(a.server) {
		return box.ErrUnauthorized
	}
	if err := a.client.Session(a.ctx); err != nil {
		return err
	}
	keys, err := a.client.PublicKeys(a.ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(keys, key) {
		return box.ErrConflict
	}
	return nil
}

// Registration is a separate append-only action. Failure never rolls back
// an explicitly approved local install or reports that login succeeded.
func (a *app) offerServerRegistration(key box.PublicKey, login string) (err error) {
	if sshconfig.CheckUser(login) != nil {
		fmt.Println("  Add this destination in Box manually. This account name cannot be used as an SSH alias login.")
		return nil
	}
	fmt.Println("  Box operators can see saved server details. A saved destination is unverified.")
	ok, err := a.confirm("Also register this server as a destination on Box?")
	if err != nil || !ok {
		return err
	}
	defer func() {
		if err != nil {
			fmt.Println("  The public key remains on this server. Check Box before retrying A → 1.")
		}
	}()
	alias, err := a.checked("SSH alias", "", sshconfig.CheckAlias)
	if err != nil {
		return err
	}
	host, err := a.checked("Server IP or hostname reachable from the client", "", sshconfig.CheckHostName)
	if err != nil {
		return err
	}
	port, err := a.sshPort(22)
	if err != nil {
		return err
	}
	field("Destination", fmt.Sprintf("%s   %s@%s   port %d", alias, login, host, port))
	field("Box", a.server.endpoint())
	field("Fingerprint", key.Fingerprint)
	ok, err = a.confirm("Share these connection details with Box?")
	if err != nil || !ok {
		return err
	}
	if err = a.checkPublicKey(key); err != nil {
		return err
	}
	if err = a.client.RegisterServer(a.ctx, key, alias, host, login, port); err != nil {
		return err
	}
	fmt.Println("  Destination saved as unverified. On the connecting device, review X to sync, then V to verify.")
	return nil
}

// updateAuthorized shares the normal local lock across all sskeys processes.
// The file layer separately checks for changes made by an outside editor.
func (a *app) updateAuthorized(write func() error) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	return write()
}

// reviewAuthorized identifies the selected line, even when the same key
// has different restrictions on multiple lines. Never echo option values.
func (a *app) reviewAuthorized(snapshot *authorized.Snapshot, remove bool) error {
	entries, unknown := snapshot.Entries()
	heading("Authorized public keys")
	for i, e := range entries {
		options := ""
		if e.Restricted {
			options = "   [options]"
		}
		fmt.Printf("  %d  line %d   %s%s\n     %s\n", i+1, e.Line, e.Algorithm, options, e.Fingerprint)
	}
	if unknown > 0 {
		fmt.Printf("  %d unrecognized line(s) preserved. Review manually.\n", unknown)
	}
	if len(entries) == 0 {
		fmt.Println("  No recognized authorized keys for this account.")
		return nil
	}
	if !remove {
		return nil
	}
	value, err := a.ask("Entry number to remove (Enter to cancel)", "")
	if err != nil || value == "" {
		return err
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > len(entries) {
		return errors.New("choose a listed entry")
	}
	target := entries[n-1]
	field("Remove", fmt.Sprintf("line %d   %s", target.Line, target.Fingerprint))
	if len(entries) == 1 {
		fmt.Println("  This is the last recognized key. You could lock yourself out.")
	}
	fmt.Println("  Confirm another way in first. Other lines, existing sessions and Box records stay unchanged.")
	suffix := target.Fingerprint[len(target.Fingerprint)-8:]
	typed, err := a.ask("Type the last 8 characters of the fingerprint to continue", "")
	if err != nil || typed == "" {
		return err
	}
	if typed != suffix {
		return errors.New("fingerprint did not match, no entry removed")
	}
	ok, err := a.confirm("Remove this line? This cannot be undone.")
	if err != nil || !ok {
		return err
	}
	if err = a.updateAuthorized(func() error { return snapshot.Remove(target) }); err != nil {
		return err
	}
	fmt.Println("  Removed the selected authorized_keys entry.")
	return nil
}

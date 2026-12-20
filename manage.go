package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/50UM3N/sskeys/internal/backup"
	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// newKey previews the destination before collecting a passphrase. The lock
// covers the final inventory check and local changes, not the user's input.
func (a *app) newKey(purpose string) error {
	db, err := a.load()
	if err != nil {
		return err
	}
	k := record{Purpose: purpose, Port: 22}
	suggestion := ""
	if purpose == "github" {
		heading("New GitHub deploy key")
		_, err = a.checked("GitHub URL or owner/repository", "", func(input string) error {
			repo, err := parseRepo(input)
			k.Repo = repo
			return err
		})
		if err != nil {
			return err
		}
		k.Host, k.User = "github.com", "git"
		suggestion = "gh-" + strings.ReplaceAll(k.Repo, "/", "-")
		if len(suggestion) > 128 || strings.HasSuffix(suggestion, ".") {
			suggestion = ""
		}
	} else {
		heading("New server login key")
	}
	k.Alias, err = a.checked("SSH alias", suggestion, func(alias string) error {
		if db.find(alias) != -1 {
			return errors.New("alias already in use")
		}
		return sshconfig.CheckAlias(alias)
	})
	if err != nil {
		return err
	}
	if purpose == "server" {
		if err = a.serverDetails(&k); err != nil {
			return err
		}
	} else {
		k.Write, err = a.confirm("Will this deployment need push access?")
		if err != nil {
			return err
		}
	}
	if err = sshconfig.Validate(k.host(a.dir)); err != nil {
		return err
	}
	fmt.Println()
	field("Alias", k.Alias)
	field("Destination", k.target())
	fmt.Println("  This saves an Ed25519 key pair and an SSH alias on this machine.")
	pass, err := a.passphrase("Key passphrase (hidden, Enter for none)", nil)
	if err != nil {
		return err
	}
	defer clear(pass)
	lock, err := a.lock()
	if err != nil {
		return err
	}
	var saved record
	defer func() {
		lock.Close()
		if saved.File != "" {
			a.offerUpload(saved, pass)
		}
	}()
	db, err = a.load()
	if err != nil {
		return err
	}
	k, err = a.create(db, k, pass)
	if err != nil {
		return err
	}
	fmt.Println(paint(good, "  Key and SSH alias saved."))
	saved = k
	return a.show(k)
}

// serverDetails shares prompts between creation and editing. A single
// dash clears a saved jump alias without changing the other fields.
func (a *app) serverDetails(k *record) error {
	var err error
	k.Host, err = a.checked("Server IP or hostname", k.Host, sshconfig.CheckHostName)
	if err != nil {
		return err
	}
	k.User, err = a.checked("SSH user", k.User, sshconfig.CheckUser)
	if err != nil {
		return err
	}
	_, err = a.checked("SSH port", strconv.Itoa(k.Port), func(value string) error {
		port, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("enter a numeric port from 1 to 65535")
		}
		k.Port = port
		return sshconfig.CheckPort(port)
	})
	if err != nil {
		return err
	}
	_, err = a.checked("Jump alias (optional, - to clear)", k.Jump, func(value string) error {
		if value == "-" {
			value = ""
		}
		k.Jump = value
		return sshconfig.CheckJump(k.Alias, value)
	})
	return err
}

// show separates the single copyable public line from the setup commands.
func (a *app) show(k record) error {
	public, err := a.publicLine(k)
	if err != nil {
		return err
	}
	heading(k.Alias)
	field("Destination", k.target())
	field("Created", k.Created.Format("2006-01-02"))
	field("Fingerprint", k.Fingerprint)
	fmt.Printf("\n  %s\n%s\n\n", paint(bold, "Public key"), public)
	if k.Purpose == "server" {
		fmt.Printf("  Ask the administrator to add this line to %s's ~/.ssh/authorized_keys.\n", k.User)
		field("Connect", "ssh "+k.Alias)
	} else {
		fmt.Printf("  Add the public key at https://github.com/%s/settings/keys\n  Use %s as the title. ", k.Repo, k.Alias)
		if k.Write {
			fmt.Println("Enable 'Allow write access' for pushes.")
		} else {
			fmt.Println("Leave 'Allow write access' off for read-only use.")
		}
		field("Clone", "git clone "+k.remote())
		field("Link", "sskeys link "+k.Alias+" .")
		field("Manual", "git remote set-url origin "+k.remote())
	}
	field("Public JSON", "sskeys export "+k.Alias)
	return nil
}

// publicEntry selects only the validated public destination for transfer.
func (a *app) publicEntry(k record) (backup.Entry, error) {
	public, err := a.publicLine(k)
	if err != nil {
		return backup.Entry{}, err
	}
	entry := backup.Entry{Alias: k.Alias, Purpose: k.Purpose, PublicKey: public}
	if k.Purpose == "github" {
		entry.Repository, entry.Write = k.Repo, &k.Write
	} else {
		entry.Host, entry.User, entry.Port, entry.ProxyJump = k.Host, k.User, k.Port, k.Jump
	}
	return entry, nil
}

// withKey resolves active aliases only, taking the file lock before any
// action that rewrites the inventory.
func (a *app) withKey(cmd string, args []string) error {
	var saved record
	if cmd == "edit" || cmd == "archive" {
		lock, err := a.lock()
		if err != nil {
			return err
		}
		defer func() {
			lock.Close()
			if saved.File != "" {
				a.offerUpload(saved, nil)
			}
		}()
	}
	db, err := a.load()
	if err != nil {
		return err
	}
	idx := db.find(args[0])
	if idx < 0 {
		return errors.New("no active key with that alias. Run sskeys list")
	}
	k := &db.Keys[idx]
	switch cmd {
	case "show":
		return a.show(*k)
	case "export":
		entry, err := a.publicEntry(*k)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(entry)
	case "backup":
		return a.backup(*k, args[1])
	case "edit":
		if k.Purpose != "server" {
			return errors.New("only server login settings can be edited")
		}
		heading("Edit " + k.Alias)
		if err := a.serverDetails(k); err != nil {
			return err
		}
		if err := sshconfig.Validate(k.host(a.dir)); err != nil {
			return err
		}
	case "archive":
		for _, other := range db.Keys {
			if !other.Archived && strings.EqualFold(other.Jump, k.Alias) {
				return fmt.Errorf("%s still uses this jump host", other.Alias)
			}
		}
		heading("Archive " + k.Alias)
		fmt.Println("  Both key files stay on disk. Revoke access separately on GitHub or the server.")
		k.Archived = true
	case "link":
		dir := "."
		if len(args) > 1 {
			dir = args[1]
		}
		return a.link(*k, dir)
	default:
		return errors.New("unknown command. Run sskeys --help")
	}
	ok, err := a.confirm(fmt.Sprintf("Confirm %s of %s (%s)?", cmd, k.Alias, k.target()))
	if err != nil || !ok {
		return err
	}
	if err = a.commit(db); err != nil {
		return err
	}
	fmt.Println(paint(good, "  Inventory and SSH config saved."))
	saved = *k
	return nil
}

// sync rebuilds the managed block using the last saved local inventory.
func (a *app) sync() error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := a.load()
	if err != nil {
		return err
	}
	if len(db.Keys) == 0 {
		return errors.New("no saved keys to sync")
	}
	hosts := db.hosts(a.dir)
	if err := sshconfig.Apply(filepath.Join(a.home, ".ssh"), hosts); err != nil {
		return err
	}
	fmt.Printf("Rebuilt %d SSH aliases.\n", len(hosts))
	return nil
}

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
	k := record{Purpose: purpose}
	suggestion := ""
	switch purpose {
	case "github", "github-account":
		if err := a.githubDetails(&k); err != nil {
			return err
		}
		suggestion = "gh-" + strings.ReplaceAll(k.Repo, "/", "-")
		if purpose == "github-account" {
			suggestion = "gh-" + k.User
		}
		if sshconfig.CheckAlias(suggestion) != nil {
			suggestion = ""
		}
	case "local":
		heading("New local key")
	case "server":
		k.Port = 22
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
	} else if purpose == "github" {
		k.Write, err = a.confirm("Will this deployment need push access?")
		if err != nil {
			return err
		}
	}
	if err = k.validateTarget(a.dir); err != nil {
		return err
	}
	fmt.Println()
	field("Alias", k.Alias)
	field("Destination", k.target())
	fmt.Println("  This saves an Ed25519 key pair on this machine.")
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
			a.afterSave(saved, pass, true)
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
	fmt.Println(paint(good, "  Key saved locally."))
	saved = k
	return a.setup(k, !a.tty)
}

// sshPort asks for a valid TCP port during setup or registration.
func (a *app) sshPort(current int) (int, error) {
	var port int
	_, err := a.checked("SSH port", strconv.Itoa(current), func(value string) error {
		number, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("enter a numeric port from 1 to 65535")
		}
		port = number
		return sshconfig.CheckPort(port)
	})
	return port, err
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
	k.Port, err = a.sshPort(k.Port)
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
func (a *app) show(k record) error { return a.setup(k, true) }

func (a *app) setup(k record, commands bool) error {
	public, err := a.publicLine(k)
	if err != nil {
		return err
	}
	heading(k.Alias)
	field("Destination", k.target())
	field("Created", k.Created.Format("2006-01-02"))
	field("Fingerprint", k.Fingerprint)
	fmt.Printf("\n  %s\n%s\n\n", paint(bold, "Public key"), public)
	if k.Purpose == "local" {
		fmt.Println("  No destination. Use sskeys edit " + k.Alias + " to assign a server.")
	} else if k.Purpose == "github-account" {
		field("Add key", "https://github.com/settings/keys")
		fmt.Println("  Choose Authentication Key. For an SSO organization, use Configure SSO.")
	} else if k.Purpose == "server" {
		fmt.Printf("  Ask the administrator to add this line to %s's ~/.ssh/authorized_keys.\n", k.User)

	} else {
		fmt.Printf("  Add the public key at https://github.com/%s/settings/keys\n  Use %s as the title. ", k.Repo, k.Alias)
		if k.Write {
			fmt.Println("Enable 'Allow write access' for pushes.")
		} else {
			fmt.Println("Leave 'Allow write access' off for read-only use.")
		}
	}
	if commands {
		a.commands(k)
	}
	if k.Purpose != "local" {
		field("Verify", "sskeys verify "+k.Alias)
	}
	field("Public JSON", "sskeys export "+k.Alias)
	return nil
}

func (a *app) commands(k record) {
	if k.Unmanaged {
		field("Config", "External alias. Check your SSH config before using it.")
	}
	switch k.Purpose {
	case "local":
		return
	case "server":
		field("Connect", "ssh "+k.Alias)
	case "github-account":
		field("Clone", "git clone git@"+k.Alias+":OWNER/REPO.git")
		field("Link", "sskeys link "+k.Alias+" .")
	case "github":
		field("Clone", "git clone "+k.remote())
		field("Link", "sskeys link "+k.Alias+" .")
		field("Manual", "git remote set-url origin "+k.remote())
	}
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
				a.afterSave(saved, nil, false)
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
	parent := &db.Keys[idx]
	selected := parent.at(args[0])
	k := &selected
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
		heading("Edit " + k.Alias)
		if k.Purpose == "github" || k.Purpose == "github-account" {
			if err := a.githubDetails(k); err != nil {
				return err
			}
			if k.Purpose == "github" {
				k.Write, err = a.confirm("Will this deployment need push access?")
				if err != nil {
					return err
				}
			}
		} else {
			k.Purpose = "server"
			if k.Port == 0 {
				k.Port = 22
			}
			if err := a.serverDetails(k); err != nil {
				return err
			}
		}
		if err := k.validateTarget(a.dir); err != nil {
			return err
		}
		if err := parent.updateTarget(*k); err != nil {
			return err
		}
	case "archive":
		for _, other := range db.allTargets() {
			if !other.Archived && other.Fingerprint != parent.Fingerprint && parent.hasAlias(other.Jump) {
				return fmt.Errorf("%s still uses this jump host", other.Alias)
			}
		}
		heading("Archive " + k.Alias)
		if len(parent.Destinations) > 0 {
			fmt.Println("  This archives the entire identity. Use M to detach one destination.")
			for _, target := range parent.targets() {
				field("Alias", target.Alias)
			}
		}
		fmt.Println("  Both key files stay on disk. Revoke access separately on GitHub or the server.")
		k = parent
		k.Default, k.DefaultAlias, k.Fallback = false, "", false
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

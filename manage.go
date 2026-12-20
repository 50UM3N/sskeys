package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/50UM3N/sskeys/internal/sshconfig"
)

func (a *app) newKey(purpose string) error {
	k := record{Purpose: purpose, Port: 22}
	var err error
	suggestion := ""
	if purpose == "github" {
		fmt.Println("\n  GITHUB DEPLOY KEY")
		url, e := a.ask("GitHub repository URL", "")
		if e != nil {
			return e
		}
		k.Repo, err = parseRepo(url)
		if err != nil {
			return err
		}
		k.Host, k.User = "github.com", "git"
		suggestion = "gh-" + strings.ReplaceAll(k.Repo, "/", "-")
		if len(suggestion) > 128 || strings.HasSuffix(suggestion, ".") {
			suggestion = ""
		}
	} else {
		fmt.Println("\n  SERVER LOGIN")
	}
	k.Alias, err = a.ask("Unique SSH alias", suggestion)
	if err != nil {
		return err
	}
	if strings.EqualFold(k.Alias, "github.com") || strings.EqualFold(k.Alias, "ssh.github.com") {
		return errors.New("choose a separate alias to keep other GitHub URLs unchanged")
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
	db, err := a.load()
	if err != nil {
		return err
	}
	if db.find(k.Alias) != -1 {
		return errors.New("alias already in use")
	}
	fmt.Printf("\n  %s  ->  %s\n  A new Ed25519 pair and a managed SSH alias will be saved locally.\n", k.Alias, k.target())
	pass, err := a.passphrase()
	if err != nil {
		return err
	}
	defer clear(pass)
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err = a.load()
	if err != nil {
		return err
	}
	k, err = a.create(db, k, pass)
	if err != nil {
		return err
	}
	return a.show(k)
}

func (a *app) serverDetails(k *record) error {
	var err error
	k.Host, err = a.ask("Server IP or hostname", k.Host)
	if err != nil {
		return err
	}
	k.User, err = a.ask("SSH login user", k.User)
	if err != nil {
		return err
	}
	port, err := a.ask("SSH port", strconv.Itoa(k.Port))
	if err != nil {
		return err
	}
	k.Port, err = strconv.Atoi(port)
	if err != nil {
		return errors.New("enter a numeric port from 1 to 65535")
	}
	k.Jump, err = a.ask("Jump host alias (optional, - to clear)", k.Jump)
	if k.Jump == "-" {
		k.Jump = ""
	}
	return err
}

func (a *app) show(k record) error {
	public, err := a.publicLine(k)
	if err != nil {
		return err
	}
	fmt.Printf("\n  %s  |  %s  |  %s\n  %s\n\nPublic key\n%s\n\n", k.Alias, k.target(), k.Created.Format("2006-01-02"), k.Fingerprint, public)
	if k.Purpose == "server" {
		fmt.Printf("Ask the server administrator to add this public line to %s's ~/.ssh/authorized_keys.\nThen connect with  ssh %s\n", k.User, k.Alias)
	} else {
		fmt.Printf("Add the public key at https://github.com/%s/settings/keys\nUse %s as the title. ", k.Repo, k.Alias)
		if k.Write {
			fmt.Println("Enable 'Allow write access' for pushes.")
		} else {
			fmt.Println("Leave 'Allow write access' off for read-only use.")
		}
		fmt.Printf("\n  New checkout       git clone %s\n  Existing checkout  sskeys link %s .\n  Manual setup       git remote set-url origin %s\n", k.remote(), k.Alias, k.remote())
	}
	return nil
}

func (a *app) list() error {
	db, err := a.load()
	if err != nil {
		return err
	}
	if len(db.Keys) == 0 {
		fmt.Println("No local keys yet. Run sskeys server or sskeys github.")
		return nil
	}
	out := tabwriter.NewWriter(os.Stdout, 0, 4, 3, ' ', 0)
	fmt.Fprintln(out, "ALIAS\tPURPOSE\tDESTINATION\tCREATED\tLOCAL STATE")
	for _, k := range db.Keys {
		state := "ready"
		if k.Archived {
			state = "archived"
		} else if fi, e := os.Lstat(k.host(a.dir).IdentityFile); e != nil || !fi.Mode().IsRegular() {
			state = "missing private key"
		} else if _, e := a.publicLine(k); e != nil {
			state = "check public key"
		}
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\n", k.Alias, k.Purpose, k.target(), k.Created.Format("2006-01-02"), state)
	}
	return out.Flush()
}

func (a *app) withKey(cmd string, args []string) error {
	if cmd == "edit" || cmd == "archive" {
		lock, err := a.lock()
		if err != nil {
			return err
		}
		defer lock.Close()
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
	case "edit":
		if k.Purpose != "server" {
			return errors.New("only server login settings can be edited")
		}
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
		fmt.Println("Both key files stay on disk. Revoke access separately on GitHub or the server.")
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
	fmt.Println("Saved inventory and SSH config.")
	return nil
}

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
	hosts, err := db.hosts(a.dir)
	if err != nil {
		return err
	}
	if err := sshconfig.Apply(filepath.Join(a.home, ".ssh"), hosts); err != nil {
		return err
	}
	fmt.Printf("Rebuilt %d SSH aliases.\n", len(hosts))
	return nil
}

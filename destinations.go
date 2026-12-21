package main

import (
	"errors"
	"fmt"
	"net/mail"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
)

func (a *app) createMenu(kind string) error {
	server := kind == "server"
	items := []menuAction{
		{"1", "github-account", "Account for development"},
		{"2", "github", "Deploy one repository"},
		{"3", "default", "Set default account"},
		{"4", "reset", "Clear default account"},
	}
	title := "GitHub keys"
	if server {
		title = "Server and local keys"
		items = []menuAction{
			{"1", "server", "Generate server key"},
			{"2", "import", "Import a private key"},
			{"3", "restore", "Restore from Box"},
			{"4", "local", "Local key only"},
		}
		if a.localOnly || a.client != nil && (a.client.Scope == "backup" || a.client.Scope == "metadata") {
			items = append(items[:2], items[3:]...)
		}
	}
	choice, err := a.menuChoice([]commandGroup{{title: title, items: items}}, false)
	if err != nil {
		return err
	}
	for _, item := range items {
		if choice != item.key && choice != item.command {
			continue
		}
		switch item.command {
		case "restore":
			return a.boxAction("restore")
		case "import":
			return a.importServer()
		case "default":
			return a.chooseKey(item)
		case "reset":
			return a.setDefault("--none")
		default:
			return a.newKey(item.command)
		}
	}
	return nil
}

func (a *app) githubDetails(k *record) error {
	if k.Purpose == "github-account" {
		heading("GitHub account")
		name, err := a.checked("GitHub username", k.User, func(name string) error {
			if !sshconfig.GitHubUser(name) {
				return errors.New("enter the GitHub login without @ or a URL")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !strings.EqualFold(k.User, name) {
			k.Default = false
		}
		k.User = name
		return nil
	}
	heading("GitHub deploy key")
	_, err := a.checked("GitHub URL or owner/repository", k.Repo, func(input string) error {
		repo, err := parseRepo(input)
		if err == nil {
			k.Repo = repo
		}
		return err
	})
	k.Host, k.User, k.Port = "github.com", "git", 22
	return err
}

// setDefault is device-local. No sync or restore may silently route ordinary
// GitHub SSH traffic to a newly downloaded account.
func (a *app) setDefault(alias string) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := a.load()
	if err != nil {
		return err
	}
	for i := range db.Keys {
		db.Keys[i].Default = false
		db.Keys[i].DefaultAlias = ""
	}
	prompt := "Remove the sskeys default for github.com?"
	if alias != "--none" {
		i := db.find(alias)
		if i < 0 || db.Keys[i].at(alias).Purpose != "github-account" {
			return errors.New("choose an active GitHub account alias")
		}
		k := db.Keys[i].at(alias)
		if k.Unmanaged {
			return errors.New("enable managed aliases in M before setting a GitHub default")
		}
		if _, err := a.publicLine(k); err != nil {
			return err
		}
		if db.Keys[i].Alias == k.Alias {
			db.Keys[i].Default = true
		} else {
			db.Keys[i].DefaultAlias = k.Alias
		}
		prompt = "Use " + k.Alias + " (@" + k.User + ") for standard github.com SSH URLs on this device?"
	}
	ok, err := a.confirm(prompt)
	if err != nil || !ok {
		return err
	}
	if err := a.commit(db); err != nil {
		return err
	}
	fmt.Println("  GitHub default updated on this device.")
	return nil
}

// checkoutIdentity only writes the selected repository's local configuration.
func (a *app) checkoutIdentity(git func(...string) *exec.Cmd) error {
	if !a.tty {
		return nil
	}
	ok, err := a.confirm("Set commit name and email for this checkout only?")
	if err != nil || !ok {
		return err
	}
	name, err := a.checked("Commit name", "", func(name string) error {
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "<>") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return errors.New("enter a name without control characters or angle brackets")
		}
		return nil
	})
	if err != nil {
		return err
	}
	email, err := a.checked("Commit email", "", func(value string) error {
		addr, err := mail.ParseAddress(value)
		if err != nil || addr.Address != value || len(value) > 254 {
			return errors.New("enter one email address")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if git("config", "--local", "user.name", name).Run() != nil || git("config", "--local", "user.email", email).Run() != nil {
		return errors.New("check user.name and user.email in this checkout, Git could not save both")
	}
	fmt.Println("  Commit author saved for this checkout.")
	return nil
}

// doctor examines managed blocks and private-file metadata without running
// user-defined Match/ProxyCommand directives or unlocking protected keys.
func (a *app) doctor() error {
	heading("SSH diagnostics")
	db, err := a.load()
	if err != nil {
		return err
	}
	dir := filepath.Join(a.home, ".ssh")
	current, err := sshconfig.Current(dir, db.hosts(a.dir))
	if err != nil {
		return err
	}
	var issue bool
	if current {
		field("Config", "Managed aliases are in sync")
	} else {
		issue = true
		field("Config", "Out of sync. Review and run sskeys sync.")
	}
	for _, k := range db.Keys {
		if k.Archived {
			continue
		}
		state := "Fingerprint matches"
		if _, err := a.publicLine(k); err != nil {
			state = "Check public file and fingerprint"
			issue = true
		} else if raw, err := private.Read(k.host(a.dir).IdentityFile); err != nil {
			state = "Private key unavailable"
			issue = true
		} else {
			err = checkExisting(raw, k.Fingerprint)
			clear(raw)
			if err != nil {
				state = "Private file mismatch or unreadable"
				issue = true
			}
		}
		field(k.Alias, state)
		for _, target := range k.targets() {
			if _, err := db.jumpRoute(target); err != nil {
				field(target.Alias, err.Error())
				issue = true
			}
		}
	}
	fmt.Println("  Does not evaluate external SSH includes or execute Match commands.")
	if issue {
		return errors.New("review the reported SSH settings")
	}
	return nil
}

// copyValue sends only validated, non-secret text to the clipboard helper.
// Always print a fallback for servers without a graphical session.
func (a *app) copyValue(k record, public bool) error {
	value, err := a.publicLine(k)
	if err != nil {
		return err
	}
	if !public {
		switch k.Purpose {
		case "github-account":
			input, err := a.ask("Repository URL or owner/repository", "")
			if err != nil {
				return err
			}
			k.Repo, err = parseRepo(input)
			if err != nil {
				return err
			}
			fallthrough
		case "github":
			value = "git clone " + k.remote()
		case "server":
			value = "ssh " + k.Alias
		default:
			return errors.New("assign a destination before copying a command")
		}
	}
	fmt.Println("  " + value)
	if err := linkAction(a.ctx, value, true); err != nil {
		return errors.New("clipboard unavailable, copy the printed line")
	}
	fmt.Println("  Copied.")
	return nil
}

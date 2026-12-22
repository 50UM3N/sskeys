package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// menuAction pairs a visible shortcut with its direct command. The same
// command name works at the menu prompt and in the shell.
type menuAction struct {
	key, command, title string
}

var actions = [][2]menuAction{
	{{"1", "server", "Server / local key"}, {"7", "vpn", "WireGuard"}},
	{{"2", "github", "GitHub keys"}, {"8", "install", "Install sskeys"}},
	{{"I", "discover", "Import SSH setup"}, {"M", "preferences", "Manage identities"}},
	{{"3", "list", "List keys"}, {"9", "check-update", "Check for updates"}},
	{{"4", "show", "Show public key"}, {"L", "link", "Link Git checkout"}},
	{{"5", "edit", "Edit destination"}, {"S", "sync", "Rebuild aliases"}},
	{{"6", "archive", "Archive alias"}, {"R", "restore", "Restore local file"}},
	{{"V", "checks", "Verify access"}, {"D", "doctor", "SSH diagnostics"}},
	{{"E", "export", "Export public JSON"}, {"?", "help", "Command guide"}},
	{{"B", "backup", "Encrypt local backup"}, {"0", "quit", "Quit"}},
	{{"A", "authorize", "Authorize this server"}, {}},
}

var boxActions = [][2]menuAction{
	{{"O", "box", "Connection settings"}, {"P", "box backup", "Back up keys"}},
	{{"G", "box restore", "Restore from Box"}, {"X", "box sync", "Compare and sync"}},
}

// actionFor accepts a shortcut or command without parsing shell input.
func actionFor(choice string) menuAction {
	for _, group := range [][][2]menuAction{actions, boxActions} {
		for _, row := range group {
			for _, item := range row {
				if strings.EqualFold(choice, item.key) || strings.EqualFold(choice, item.command) {
					return item
				}
			}
		}
	}
	return menuAction{command: strings.ToLower(choice)}
}

// menu always opens on the inventory. A failed profile check leaves the key
// actions usable. A local session only checks WireGuard on explicit request.
func (a *app) menu(local bool) error {
	setup := installedWindows()
	a.managedInstall = setup != nil
	if !local {
		if err := a.startup(); err != nil {
			return err
		}
		local = a.localOnly
	}
	if !local && a.tty {
		a.automaticUpdate(setup)
		a.startChecks()
	}
	for {
		local = local || a.localOnly
		if _, err := a.overview(local); err != nil {
			fmt.Fprintln(os.Stderr, "  Inventory:", err)
		}
		choice, err := a.menuChoice(a.homeGroups(local), true)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, errCancelled) {
			continue
		}
		if err != nil {
			return err
		}
		if choice == "" {
			if !local {
				a.refreshBox(true)
			}
			continue
		}
		action := actionFor(choice)
		cmd := action.command
		switch cmd {
		case "q", "quit":
			return nil
		case "server", "github":
			err = a.createMenu(cmd)
		case "box", "box backup", "box restore", "box sync":
			_, action, _ := strings.Cut(cmd, " ")
			err = a.boxAction(action)
		case "show", "export", "backup", "edit", "archive", "link":
			err = a.chooseKey(action)
		case "restore":
			var path, alias string
			path, err = a.ask("Backup file (Enter to go back)", "")
			if err == nil && path == "" {
				continue
			}
			if err == nil {
				alias, err = a.ask("Local alias (Enter to keep original)", "")
			}
			if err == nil {
				err = a.restore(path, alias)
			}
		case "status":
			err = a.status(local)
		case "checks", "doctor", "vpn", "list", "sync", "install", "check-update", "help", "discover", "preferences", "authorize":
			err = a.run([]string{cmd})
			if cmd == "vpn" && !local && !a.localOnly {
				a.refreshBox(true)
			}
		default:
			err = errors.New("choose a listed shortcut or command")
		}
		if errors.Is(err, errCancelled) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return err
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sskeys:", err)
		}
		if a.tty && cmd != "box" {
			fmt.Println()
			if _, err := a.ask("Enter to return to the menu", ""); err != nil && !errors.Is(err, errCancelled) {
				return err
			}
		}
	}
}

// chooseKey limits each picker to eligible active aliases. The # prefix
// leaves numeric aliases unambiguous. withKey reloads before any change.
func (a *app) chooseKey(action menuAction) error {
	cmd := action.command
	db, err := a.load()
	if err != nil {
		return err
	}
	var keys []record
	for _, k := range db.allTargets() {
		if !k.canSelect(cmd) {
			continue
		}
		keys = append(keys, k)
	}
	heading(action.title)
	if len(keys) == 0 {
		fmt.Println("  No active keys for this action.")
		return nil
	}
	a.printKeys(db, keys, true)
	fmt.Println()
	alias, err := a.ask("Alias or #number (Enter to go back)", "")
	if err != nil {
		return err
	}
	if alias == "" {
		return errCancelled
	}
	if strings.HasPrefix(alias, "#") {
		row, err := strconv.Atoi(alias[1:])
		if err != nil || row < 1 || row > len(keys) {
			return errors.New("choose a row from the list")
		}
		alias = keys[row-1].Alias
	}
	args := []string{alias}
	if cmd == "backup" {
		if db.find(alias) == -1 {
			return errors.New("choose an active key from the list")
		}
		path, err := a.ask("Save backup to", alias+".sskeys.json")
		if err != nil {
			return err
		}
		args = append(args, path)
	}
	if cmd == "link" {
		dir, err := a.ask("Checkout directory", ".")
		if err != nil {
			return err
		}
		args = append(args, dir)
	}
	if cmd == "export" {
		fmt.Println("\n  Copy the JSON line below. It includes the public key and destination.")
	}
	if cmd == "copy" || cmd == "public" {
		i := db.find(alias)
		if i < 0 {
			return errors.New("choose an active key from the list")
		}
		return a.copyValue(db.Keys[i].at(alias), cmd == "public")
	}
	if cmd == "verify" {
		return a.verifyCommand(alias, "")
	}
	if cmd == "default" {
		return a.setDefault(alias)
	}
	if cmd == "repo" {
		repo, err := a.ask("Repository URL or owner/repository", "")
		if err != nil || repo == "" {
			return err
		}
		return a.verifyCommand(alias, repo)
	}
	return a.withKey(cmd, args)
}

// canSelect mirrors the destination types accepted by each action.
func (k record) canSelect(cmd string) bool {
	if k.Archived {
		return false
	}
	switch cmd {
	case "link":
		return k.Purpose == "github" || k.Purpose == "github-account"
	case "copy", "verify":
		return k.Purpose != "local"
	case "default", "repo":
		return k.Purpose == "github-account"
	}
	return true
}

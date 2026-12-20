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
	{{"1", "server", "New server key"}, {"7", "vpn", "WireGuard"}},
	{{"2", "github", "New GitHub key"}, {"L", "link", "Link Git checkout"}},
	{{"3", "list", "List keys"}, {"S", "sync", "Rebuild SSH config"}},
	{{"4", "show", "Show public key"}, {"8", "install", "Install sskeys"}},
	{{"E", "export", "Export public JSON"}, {"9", "check-update", "Check for updates"}},
	{{"B", "backup", "Encrypt key backup"}, {"R", "restore", "Restore backup"}},
	{{"5", "edit", "Edit server"}, {"?", "help", "Command guide"}},
	{{"6", "archive", "Archive alias"}, {"0", "quit", "Quit"}},
}

var boxActions = [][2]menuAction{
	{{"O", "box", "Connect or configure"}, {"P", "box backup", "Back up all keys"}},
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

// options stacks the two sections on narrow terminals.
func options(local bool) {
	if width() < 56 {
		for column, title := range []string{"Keys", "Tools"} {
			fmt.Printf("\n  %s\n", paint(bold, title))
			for _, row := range actions {
				fmt.Printf("  %s  %s\n", paint(accent, row[column].key), row[column].title)
			}
		}
	} else {
		fmt.Printf("\n  %s%s\n", paint(bold, fmt.Sprintf("%-27s", "Keys")), paint(bold, "Tools"))
		for _, row := range actions {
			fmt.Printf("  %s  %-22s  %s  %s\n", paint(accent, row[0].key), row[0].title, paint(accent, row[1].key), row[1].title)
		}
	}
	if !local {
		fmt.Printf("\n  %s\n", paint(bold, "Box"))
		for _, row := range boxActions {
			if width() < 56 {
				for _, item := range row {
					fmt.Printf("  %s  %s\n", paint(accent, item.key), item.title)
				}
			} else {
				fmt.Printf("  %s  %-22s  %s  %s\n", paint(accent, row[0].key), row[0].title, paint(accent, row[1].key), row[1].title)
			}
		}
	}
	fmt.Println()
}

// menu always opens on the inventory. A failed profile check leaves the key
// actions usable. A local session only checks WireGuard on explicit request.
func (a *app) menu(local bool) error {
	for {
		if _, err := a.overview(local); err != nil {
			fmt.Fprintln(os.Stderr, "  Inventory:", err)
		}
		options(local)
		choice, err := a.ask("Action (Enter to refresh)", "")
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
			continue
		}
		action := actionFor(choice)
		cmd := action.command
		switch cmd {
		case "q", "quit":
			return nil
		case "server", "github":
			err = a.newKey(cmd)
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
		case "vpn", "list", "sync", "install", "check-update", "help":
			err = a.run([]string{cmd})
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
		if a.tty {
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
	for _, k := range db.Keys {
		if k.Archived || cmd == "edit" && k.Purpose != "server" || cmd == "link" && k.Purpose != "github" {
			continue
		}
		keys = append(keys, k)
	}
	heading(action.title)
	if len(keys) == 0 {
		fmt.Println("  No active keys for this action.")
		return nil
	}
	a.printKeys(keys, true)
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
	return a.withKey(cmd, args)
}

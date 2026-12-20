// sskeys manages SSH identities and an optional WireGuard profile on this machine.
package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/50UM3N/sskeys/internal/private"
	"golang.org/x/term"
)

var version = "v1.0.0-dev"

//go:embed THIRD_PARTY_LICENSE.txt
var goLicense string

const help = `sskeys   Local SSH keys and an optional WireGuard connection

Usage
  sskeys                     Open the VPN panel, then the key menu
  sskeys --local             Open the menu without checking WireGuard
  sskeys [--local] server    Create a server login key and SSH alias
  sskeys [--local] github    Create a repository deploy key and SSH alias
  sskeys list                List local keys, including archived keys
  sskeys show ALIAS          Print the public key and setup instructions
  sskeys edit ALIAS          Change a server's host, user, port or jump host
  sskeys link ALIAS [DIR]    Set a matching Git checkout's origin after confirmation
  sskeys archive ALIAS       Remove the SSH alias and retain both key files
  sskeys sync                Rebuild managed SSH aliases from the inventory
  sskeys vpn                 Open the connection panel
  sskeys vpn setup|up|status|down
  sskeys install             Copy this executable to your local bin directory
  sskeys version             Show the current version
  sskeys licenses            Show the Go and Go subrepository license
  sskeys check-update        Compare with the latest public GitHub release

Keys and the VPN profile stay under ~/.sskeys. No server account is required.`

type app struct {
	home, dir string
	in        *bufio.Reader
	tty       bool
}

func main() {
	home, err := os.UserHomeDir()
	if err == nil {
		a := &app{home: home, dir: filepath.Join(home, ".sskeys"),
			in: bufio.NewReader(os.Stdin), tty: term.IsTerminal(int(os.Stdin.Fd()))}
		err = a.run(os.Args[1:])
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			fmt.Fprintln(os.Stderr, "\nInput closed.")
		} else {
			fmt.Fprintln(os.Stderr, "sskeys:", err)
		}
		os.Exit(1)
	}
}

func (a *app) run(args []string) error {
	local := len(args) > 0 && args[0] == "--local"
	if local {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Printf("\n  sskeys  %s    |    Local SSH key manager\n", version)
		if !local {
			if err := a.startVPN(); err != nil {
				return err
			}
		}
		return a.menu()
	}
	cmd := args[0]
	args = args[1:]
	if len(args) == 0 {
		switch cmd {
		case "help", "--help", "-h":
			fmt.Println(help)
			return nil
		case "--version", "version", "-v":
			fmt.Println("sskeys", version)
			return nil
		case "licenses":
			fmt.Println("Go, golang.org/x/crypto, golang.org/x/sys and golang.org/x/term")
			fmt.Print(goLicense)
			return nil
		case "install":
			return a.install()
		case "check-update":
			return checkUpdate()
		case "list":
			return a.list()
		case "sync":
			return a.sync()
		case "server", "github":
			if !local {
				if err := a.startVPN(); err != nil {
					return err
				}
			}
			return a.newKey(cmd)
		}
	}
	if cmd == "vpn" && len(args) <= 1 && !local {
		return a.vpnAction(strings.Join(args, ""))
	}
	if (len(args) == 1 && (cmd == "show" || cmd == "edit" || cmd == "archive" || cmd == "link")) || (cmd == "link" && len(args) == 2) {
		return a.withKey(cmd, args)
	}
	return errors.New("unknown command or arguments. Run sskeys --help")
}

func (a *app) menu() error {
	for {
		fmt.Println(`
  KEYS                              SYSTEM
  1  New server login               7  WireGuard panel
  2  New GitHub deploy key          8  Install sskeys
  3  List keys                      9  Check for updates
  4  Show public key and usage      L  Link a Git checkout
  5  Edit server settings           S  Rebuild SSH config
  6  Archive an alias               0  Quit`)
		choice, err := a.ask("Choose an action", "0")
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		choice = strings.ToLower(choice)
		switch choice {
		case "0", "q", "quit":
			return nil
		case "1":
			err = a.newKey("server")
		case "2":
			err = a.newKey("github")
		case "3":
			err = a.list()
		case "4", "5", "6", "l":
			var alias string
			alias, err = a.ask("SSH alias", "")
			if err == nil && alias != "" {
				action := map[string]string{"4": "show", "5": "edit", "6": "archive", "l": "link"}[choice]
				args := []string{alias}
				if action == "link" {
					var dir string
					dir, err = a.ask("Checkout directory", ".")
					args = append(args, dir)
				}
				if err == nil {
					err = a.withKey(action, args)
				}
			}
		case "7":
			err = a.vpnAction("")
		case "8":
			err = a.install()
		case "9":
			err = checkUpdate()
		case "s":
			err = a.sync()
		default:
			fmt.Println("Choose one of the listed actions.")
		}
		if errors.Is(err, io.EOF) {
			return err
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "sskeys:", err)
		}
	}
}

func (a *app) lock() (*os.File, error) {
	if err := private.Dir(a.dir); err != nil {
		return nil, err
	}
	return private.Lock(a.dir)
}

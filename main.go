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

const help = `sskeys [--local] [COMMAND]

  Run sskeys to open the menu. Use --local to skip WireGuard checks.

Create
  server           Create a server login key and SSH alias
  github           Create a GitHub deploy key and SSH alias

Inspect
  status           Check local key files, managed aliases and WireGuard
  list             List active and archived keys
  show ALIAS       Show the public key and setup instructions
  export ALIAS     Write one public key and its destination as JSON

Recovery
  backup ALIAS FILE       Save an encrypted private key backup
  restore FILE [ALIAS]    Restore an encrypted backup under a free alias

Manage
  edit ALIAS       Change a server's host, user, port or jump host
  link ALIAS [DIR] Set a matching checkout's origin after confirmation
  archive ALIAS    Remove a managed alias and keep both key files
  sync             Rebuild managed SSH aliases from the inventory

WireGuard
  vpn              Open the connection panel
  vpn setup        Import or replace a client profile
  vpn up           Connect and check the handshake
  vpn status       Inspect the saved tunnel
  vpn down         Disconnect and keep the profile

Tools
  install          Install this executable under ~/.local/bin
  version          Show the current version
  check-update     Compare with the latest public GitHub release
  licenses         Show the dependencies' license`

type app struct {
	home, dir string
	in        *bufio.Reader
	tty       bool
}

// main keeps diagnostics off stdout so an export can be redirected safely.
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

// run dispatches direct commands without opening the menu. Only the two
// creation shortcuts offer the optional VPN step before prompting for a key.
func (a *app) run(args []string) error {
	local := len(args) > 0 && args[0] == "--local"
	if local {
		args = args[1:]
	}
	if len(args) == 0 {
		return a.menu(local)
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
		case "status":
			return a.status(local)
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
	switch cmd {
	case "backup":
		if len(args) == 2 {
			return a.withKey(cmd, args)
		}
	case "restore":
		if len(args) == 1 || len(args) == 2 {
			return a.restore(args[0], strings.Join(args[1:], ""))
		}
	case "show", "export", "edit", "archive", "link":
		if len(args) == 1 || cmd == "link" && len(args) == 2 {
			return a.withKey(cmd, args)
		}
	}
	return errors.New("unknown command or arguments. Run sskeys --help")
}

// lock serializes local mutations. Closing the file releases the lock.
func (a *app) lock() (*os.File, error) {
	if err := private.Dir(a.dir); err != nil {
		return nil, err
	}
	return private.Lock(a.dir)
}

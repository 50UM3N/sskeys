// sskeys manages SSH identities and an optional WireGuard profile on this machine.
package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/vpn"
	"golang.org/x/term"
)

var version = "v2.5.0-dev"

//go:embed THIRD_PARTY_LICENSE.txt
var goLicense string

const help = `sskeys [--local] [COMMAND]

  Run sskeys to open the menu. Use --local for this invocation without Box or VPN prompts.

Create
  server           Create a server login key and SSH alias
  github           Create a GitHub deploy key and SSH alias
  account          Create a GitHub development identity
  import           Verify and import an existing server key
  discover         Review existing SSH config and choose keys to import
  preferences      Manage destinations, default SSH key and sync policy
  local            Generate a key without a destination

Inspect
  status           Check local key files, managed aliases and WireGuard
  list             List active and archived keys
  verify ALIAS [REPO]  Test the exact key (optional repo for an account)
  verify --all     Test all active destinations
  checks           View history or configure startup checks
  doctor           Diagnose SSH configuration and key files
  show ALIAS       Show the public key and setup instructions
  export ALIAS     Write one public key and its destination as JSON

Recovery
  backup ALIAS FILE       Save an encrypted private key backup
  restore FILE [ALIAS]    Restore an encrypted backup under a free alias

Box
  box              Open the Box connection and sync menu
  box connect      Configure Box, verify TLS and use an app token
  box token        Sign in with a new app token
  box login        Resume access to the saved Box
  box store        Protect the signed-in token on this device
  box security     Open token management in your browser
  box list         Inspect the public Box inventory
  box certificate  Update the trusted certificate for this Box
  box check        Diagnose the network, certificate and session
  box logout       End the current session and forget the token
  box backup       Review eligible keys for backup, including archived keys
  box restore      Review and restore your keys from Box
  box sync         Compare both sides and resolve changes
  box migrate      Copy your vault to a replacement Box
  Add --select to backup, sync, restore or migrate for a picker in line mode.
  box offline      Stay local until the next explicit connection

Manage
  authorize [box|paste|list|remove]  Manage this user's authorized_keys
  edit ALIAS       Assign a local key or edit a destination
  link ALIAS [DIR] Set a matching checkout's origin after confirmation
  default ALIAS    Use an account for github.com (--none to reset)
  archive ALIAS    Remove a managed alias and keep both key files
  sync             Rebuild managed SSH aliases from the inventory

WireGuard
  vpn              Check tools and open the connection panel
  vpn setup        Import or replace a client profile
  vpn up           Offer tool setup and connect until you exit
  vpn status       Check active VPNs, routes, conflicts and tunnel ownership
  vpn down         Disconnect and keep the profile

Tools
  install          Install a portable copy under ~/.local/bin
  version          Show the current version
  check-update     Check GitHub and manage installed Windows updates
  licenses         Show the dependencies' licenses`

type app struct {
	home, dir      string
	in             *bufio.Reader
	tty            bool
	session        *vpn.Session
	ctx            context.Context
	localOnly      bool
	client         *box.Client
	server         boxSettings
	input          *terminalInput
	health         boxHealth
	access         []byte
	signedOut      bool
	selectBoxKeys  bool
	update         *pendingUpdate
	managedInstall bool
}

// main keeps diagnostics off stdout so an export can be redirected safely.
func main() {
	home, err := os.UserHomeDir()
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		input := &terminalInput{Context: ctx}
		a := &app{input: input, home: home, dir: filepath.Join(home, ".sskeys"), ctx: ctx,
			in: bufio.NewReader(input), tty: term.IsTerminal(int(os.Stdin.Fd()))}
		err = a.execute(os.Args[1:])
		stop()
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

// execute owns the entire process lifetime, including nested menu actions.
// Direct commands hold a new tunnel open until the operator is done with it.
func (a *app) execute(args []string) (err error) {
	defer func() {
		a.signOut()
		if a.session != nil {
			err = errors.Join(err, a.disconnect())
		}
		if a.update != nil {
			if err == nil && a.ctx.Err() == nil {
				err = a.update.install()
			}
			if err != nil || a.ctx.Err() != nil {
				a.update.discard()
			}
		}
	}()
	err = a.run(args)
	if err == nil && len(args) > 0 && args[0] != "--local" && a.session != nil {
		_, err = a.ask("Press Enter to disconnect and exit", "")
		if err == io.EOF || err == errCancelled {
			return nil
		}
	}
	if err == context.Canceled {
		return nil
	}
	return err
}

// run dispatches direct commands. Destination setup offers an optional VPN.
func (a *app) run(args []string) error {
	local := len(args) > 0 && args[0] == "--local"
	if local {
		a.localOnly = true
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
			fmt.Println("Go, golang.org/x/crypto, golang.org/x/sys, golang.org/x/term, go-keyring, wincred and dbus")
			fmt.Print(goLicense)
			return nil
		case "install":
			return a.install()
		case "check-update":
			return a.checkUpdate()
		case "status":
			return a.status(local)
		case "list":
			return a.list()
		case "sync":
			return a.sync()
		case "doctor":
			return a.doctor()
		case "checks":
			return a.checkMenu()
		case "import":
			return a.importServer()
		case "discover":
			return a.discoveryMenu()
		case "preferences":
			return a.identityPreferences()
		case "server", "github", "account", "local":
			if cmd == "account" {
				cmd = "github-account"
			}
			if !local && cmd != "local" {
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
	if cmd == "authorize" && len(args) <= 1 {
		return a.authorizeServer(strings.Join(args, ""))
	}
	if cmd == "box" && len(args) == 2 && args[1] == "--select" && !a.localOnly {
		switch args[0] {
		case "backup", "sync", "restore", "migrate":
			a.selectBoxKeys = true
			return a.boxAction(args[0])
		}
	}
	if cmd == "box" && len(args) <= 1 && !a.localOnly {
		return a.boxAction(strings.Join(args, ""))
	}
	switch cmd {
	case "verify":
		if len(args) == 1 || len(args) == 2 && args[0] != "--all" {
			return a.verifyCommand(args[0], strings.Join(args[1:], ""))
		}
	case "default":
		if len(args) == 1 {
			return a.setDefault(args[0])
		}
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

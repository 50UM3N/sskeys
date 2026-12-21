package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/identity"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// importSource reads a single existing file or a hidden terminal paste.
// File paths and pasted data do not become part of the new inventory.
func (a *app) importSource() ([]byte, error) {
	choice, err := a.ask("[1] Private key file   [2] Hidden paste", "1")
	if err != nil {
		return nil, err
	}
	var raw []byte
	switch choice {
	case "1":
		path, err := a.ask("Private key path", "")
		if err != nil {
			return nil, err
		}
		raw, err = private.Read(strings.Trim(path, "\""))
		if err != nil {
			return nil, errors.New("cannot read private key, choose a regular file")
		}
	case "2":
		if !a.tty {
			return nil, errors.New("hidden paste requires an interactive terminal, use a file instead")
		}
		fmt.Println("  Paste one private key. Type END on a new line and press Enter.")
		raw, err = a.secret("Private key (hidden)", true)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("choose 1 or 2")
	}
	return singlePrivateKey(raw)
}

// singlePrivateKey rejects ambiguous input for both manual and setup imports.
func singlePrivateKey(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) <= 32768 && bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) && bytes.Count(trimmed, []byte("-----BEGIN ")) == 1 {
		block, rest := pem.Decode(trimmed)
		if block != nil {
			clear(block.Bytes)
			if len(bytes.TrimSpace(rest)) == 0 && strings.HasSuffix(block.Type, "PRIVATE KEY") {
				return raw, nil
			}
		}
	}
	clear(raw)
	return nil, errors.New("expected a single OpenSSH or PEM private key up to 32 KiB")
}

// importServer confirms login with the exact in-memory key. No local key,
// alias or Box record is created before a successful probe and explicit save.
func (a *app) importServer() error {
	heading("Import a server key")
	db, err := a.load()
	if err != nil {
		return err
	}
	raw, err := a.importSource()
	if err != nil {
		return err
	}
	defer clear(raw)
	key, err := identity.Parse(raw, nil, "")
	var protected *ssh.PassphraseMissingError
	var pass []byte
	if errors.As(err, &protected) {
		pass, err = a.secret("Existing SSH passphrase (hidden)", false)
		if err != nil {
			return err
		}
		defer clear(pass)
		key, err = identity.Parse(raw, pass, "")
	}
	if err != nil {
		return err
	}
	defer identity.Clear(key)
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return err
	}
	k := record{Purpose: "server", Port: 22, Fingerprint: ssh.FingerprintSHA256(pub)}
	field("Key type", pub.Type())
	field("Fingerprint", k.Fingerprint)
	for _, other := range db.Keys {
		if other.Fingerprint == k.Fingerprint {
			return errors.New("this identity is already saved as " + other.Alias)
		}
	}
	k.Alias, err = a.checked("SSH alias", "", func(alias string) error {
		if db.find(alias) != -1 {
			return errors.New("alias already in use")
		}
		return sshconfig.CheckAlias(alias)
	})
	if err != nil {
		return err
	}
	if err := a.serverDetails(&k); err != nil {
		return err
	}
	if err := k.validateTarget(a.dir); err != nil {
		return err
	}
	for {
		result, err := a.probe(db, k, key, "", true)
		if err != nil {
			return err
		}
		if result.Status == "verified" {
			break
		}
		action, err := a.ask("[R] Retry   [E] Edit server   [Enter] Cancel", "")
		if err != nil {
			return err
		}
		switch strings.ToLower(action) {
		case "r":
			continue
		case "e":
			if err := a.serverDetails(&k); err != nil {
				return err
			}
		default:
			return errors.New("no key saved")
		}
	}
	checked := time.Now()
	target := db.checkTarget(k)
	yes, err := a.confirm("Save a managed OpenSSH copy and alias? The original stays untouched.")
	if err != nil || !yes {
		return err
	}
	if len(pass) == 0 {
		pass, err = a.passphrase("Local SSH passphrase (hidden, Enter for none)", nil)
		if err != nil {
			return err
		}
		defer clear(pass)
	}
	lock, err := a.lock()
	if err != nil {
		return err
	}
	db, err = a.load()
	if err == nil && target != db.checkTarget(k) {
		err = errors.New("jump route changed, verify again before saving")
	}
	if err == nil {
		k, err = a.saveKey(db, k, key, pass)
	}
	lock.Close()
	if err != nil {
		return err
	}
	a.commands(k)
	if err := a.recordCheck(k, target, "verified", checked); err != nil {
		return fmt.Errorf("saved locally but could not record the check: %w", err)
	}
	a.offerUpload(k, pass)
	return nil
}

package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/50UM3N/sskeys/internal/backup"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// backup unlocks the local key only for this operation. An exclusive create
// prevents overwriting an existing backup, SSH key or other file.
func (a *app) backup(k record, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return errors.New("choose a new backup file, the destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	entry, err := a.publicEntry(k)
	if err != nil {
		return err
	}
	entry.PublicKey = strings.TrimSuffix(entry.PublicKey, " sskeys-"+k.Alias)
	heading("Back up " + k.Alias)
	field("Destination", k.target())
	field("Fingerprint", k.Fingerprint)
	raw, err := private.Read(k.host(a.dir).IdentityFile)
	if err != nil {
		return err
	}
	defer clear(raw)
	var current []byte
	var protected *ssh.PassphraseMissingError
	parsed, err := ssh.ParseRawPrivateKey(raw)
	if errors.As(err, &protected) {
		current, err = a.secret("Current SSH passphrase (hidden)", false)
		if err != nil {
			return err
		}
		defer clear(current)
		parsed, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, current)
	}
	key, ok := parsed.(*ed25519.PrivateKey)
	if err != nil || !ok {
		return errors.New("could not unlock the local OpenSSH Ed25519 private key")
	}
	defer clear(*key)
	fmt.Println("  Choose a separate recovery passphrase of 12 to 256 bytes.")
	fmt.Println("  Keep it somewhere safe. You will need it to restore this backup.")
	pass, err := a.passphrase("New recovery passphrase (hidden)", func(next []byte) error {
		if err := backup.CheckPassphrase(next); err != nil {
			return err
		}
		if bytes.Equal(next, current) {
			return errors.New("choose a recovery passphrase different from the SSH passphrase")
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer clear(pass)
	data, err := backup.Seal(entry, *key, pass)
	if err != nil {
		return err
	}
	if err = private.Create(path, append(data, '\n')); err != nil {
		return err
	}
	fmt.Printf("  Encrypted backup saved to %q. The destination and public key remain visible.\n", path)
	return nil
}

// restoredRecord checks signed metadata before displaying it. Only the
// user's local alias may differ from the original destination settings.
func (a *app) restoredRecord(file backup.Verified, alias string) (record, error) {
	entry := file.Entry()
	k := record{
		Alias: entry.Alias, Purpose: entry.Purpose, Fingerprint: file.Fingerprint(),
		Host: entry.Host, User: entry.User, Port: entry.Port, Jump: entry.ProxyJump,
	}
	switch k.Purpose {
	case "github":
		if entry.Write == nil || k.Host != "" || k.User != "" || k.Port != 0 || k.Jump != "" {
			return record{}, errors.New("invalid GitHub destination in backup")
		}
		k.Host, k.User, k.Port = "github.com", "git", 22
		k.Repo, k.Write = entry.Repository, *entry.Write
	case "server":
		if entry.Repository != "" || entry.Write != nil {
			return record{}, errors.New("invalid server destination in backup")
		}
	}
	if err := k.validateTarget(a.dir); err != nil {
		return record{}, err
	}
	if alias != "" {
		k.Alias = alias
		if err := sshconfig.Validate(k.host(a.dir)); err != nil {
			return record{}, err
		}
	}
	return k, nil
}

// restore verifies the signed destination before prompting and checks the
// decrypted identity before writing any key material.
func (a *app) restore(path, alias string) error {
	raw, err := private.Read(path)
	if err != nil {
		return err
	}
	file, err := backup.Parse(raw)
	if err != nil {
		return err
	}
	k, err := a.restoredRecord(file, alias)
	if err != nil {
		return err
	}
	db, err := a.load()
	if err != nil {
		return err
	}
	if db.find(k.Alias) != -1 {
		return errors.New("alias already in use. Run sskeys restore FILE NEW-ALIAS")
	}
	for _, existing := range db.Keys {
		if existing.Fingerprint == k.Fingerprint {
			return errors.New("that identity is already in the local inventory")
		}
	}
	heading("Restore SSH key")
	if k.Alias != file.Entry().Alias {
		field("Original", file.Entry().Alias)
	}
	field("Alias", k.Alias)
	field("Destination", k.target())
	field("Fingerprint", k.Fingerprint)
	fmt.Println("  Compare this fingerprint with a trusted copy before continuing.")
	ok, err := a.confirm("Restore this key and add the SSH alias?")
	if err != nil || !ok {
		return err
	}
	pass, err := a.secret("Recovery passphrase (hidden)", false)
	if err != nil {
		return err
	}
	defer clear(pass)
	key, err := file.Open(pass)
	if err != nil {
		return err
	}
	defer clear(key)
	local, err := a.passphrase("New local SSH passphrase (hidden)", func(next []byte) error {
		if len(bytes.TrimSpace(next)) == 0 || bytes.Equal(pass, next) {
			return errors.New("enter a nonempty SSH passphrase different from the recovery passphrase")
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer clear(local)
	lock, err := a.lock()
	if err != nil {
		return err
	}
	var saved record
	defer func() {
		lock.Close()
		if saved.File != "" {
			a.offerUpload(saved, local)
		}
	}()
	db, err = a.load()
	if err != nil {
		return err
	}
	restored, err := a.saveKey(db, k, key, local)
	if err != nil {
		return err
	}
	saved = restored
	fmt.Printf("  Restored %s. Use sskeys show %s to review the public key.\n", k.Alias, k.Alias)
	return nil
}

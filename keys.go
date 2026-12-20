package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// A record indexes a pair of local files. Never serialize private key bytes
// or passphrases into the inventory.
type record struct {
	Alias       string    `json:"alias"`
	Purpose     string    `json:"purpose"`
	Host        string    `json:"host"`
	User        string    `json:"user"`
	Port        int       `json:"port"`
	Jump        string    `json:"proxyJump,omitempty"`
	Repo        string    `json:"repository,omitempty"`
	Write       bool      `json:"writeAccessRequested,omitempty"`
	File        string    `json:"identityFile"`
	Fingerprint string    `json:"fingerprint"`
	Created     time.Time `json:"createdAt"`
	Archived    bool      `json:"archived,omitempty"`
}

type inventory struct {
	Schema int      `json:"schema"`
	Keys   []record `json:"keys"`
}

var keyName = regexp.MustCompile("^id_ed25519_[0-9a-f]{16}$")

func (r record) host(dir string) sshconfig.Host {
	return sshconfig.Host{Alias: r.Alias, HostName: r.Host, User: r.User, Port: r.Port,
		ProxyJump: r.Jump, IdentityFile: filepath.Join(dir, r.File)}
}

func (r record) target() string {
	if r.Purpose == "github" {
		access := "pull"
		if r.Write {
			access = "pull + push"
		}
		return r.Repo + " (" + access + ")"
	}
	dest := fmt.Sprintf("%s@%s port %d", r.User, r.Host, r.Port)
	if r.Jump != "" {
		dest += " via " + r.Jump
	}
	return dest
}

func (db inventory) find(alias string) int {
	for i, k := range db.Keys {
		if strings.EqualFold(k.Alias, alias) && !k.Archived {
			return i
		}
	}
	return -1
}

// validate checks local records before they can influence paths, exports or
// commands. An active alias must identify exactly one key, ignoring case.
func (db inventory) validate(dir string) error {
	if db.Schema != 1 || db.Keys == nil {
		return errors.New("unsupported or incomplete keys.json")
	}
	files := make(map[string]bool)
	aliases := make(map[string]bool)
	for _, k := range db.Keys {
		if !keyName.MatchString(k.File) || files[k.File] || k.Created.IsZero() || !validFingerprint.MatchString(k.Fingerprint) {
			return errors.New("invalid key record in keys.json")
		}
		files[k.File] = true
		if err := k.validateTarget(dir); err != nil {
			return err
		}
		if !k.Archived {
			id := strings.ToLower(k.Alias)
			if aliases[id] {
				return errors.New("duplicate active SSH alias in keys.json")
			}
			aliases[id] = true
		}
	}
	return nil
}

// validateTarget applies the same destination rules to local and restored keys.
func (k record) validateTarget(dir string) error {
	if err := sshconfig.Validate(k.host(dir)); err != nil {
		return err
	}
	switch k.Purpose {
	case "github":
		name, err := parseRepo(k.Repo)
		if err != nil || name != k.Repo || k.Host != "github.com" || k.Port != 22 || k.User != "git" || k.Jump != "" {
			return errors.New("invalid GitHub key settings")
		}
	case "server":
		if k.Repo != "" || k.Write {
			return errors.New("invalid server key settings")
		}
	default:
		return errors.New("unsupported key purpose")
	}
	return nil
}

// hosts projects validated active records into OpenSSH config order.
func (db inventory) hosts(dir string) []sshconfig.Host {
	var hosts []sshconfig.Host
	for _, k := range db.Keys {
		if !k.Archived {
			hosts = append(hosts, k.host(dir))
		}
	}
	return hosts
}

var validFingerprint = regexp.MustCompile("^SHA256:[A-Za-z0-9+/]{43}$")

// load never creates local files. A missing inventory is an empty list.
func (a *app) load() (inventory, error) {
	data, err := private.Read(filepath.Join(a.dir, "keys.json"))
	if os.IsNotExist(err) {
		return inventory{Schema: 1, Keys: []record{}}, nil
	}
	if err != nil {
		return inventory{}, err
	}
	var db inventory
	if err := json.Unmarshal(data, &db); err != nil {
		return db, fmt.Errorf("invalid keys.json: %w", err)
	}
	return db, db.validate(a.dir)
}

// commit stages metadata before rendering the managed SSH block. If OpenSSH
// config cannot be replaced, restore the old inventory under the same lock.
func (a *app) commit(db inventory) error {
	if err := db.validate(a.dir); err != nil {
		return err
	}
	path := filepath.Join(a.dir, "keys.json")
	old, err := private.Read(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	if err = private.Write(path, append(data, '\n')); err != nil {
		return err
	}
	if err = sshconfig.Apply(filepath.Join(a.home, ".ssh"), db.hosts(a.dir)); err != nil {
		var rollback error
		if old == nil {
			rollback = os.Remove(path)
		} else {
			rollback = private.Write(path, old)
		}
		return errors.Join(err, rollback)
	}
	return nil
}

// create generates an independent identity for a new alias.
func (a *app) create(db inventory, k record, passphrase []byte) (record, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return k, err
	}
	defer clear(key)
	return a.saveKey(db, k, key, passphrase)
}

// saveKey reserves both files for creation or restore. If writing the
// inventory or SSH config fails, remove only the files this call created.
func (a *app) saveKey(db inventory, k record, key ed25519.PrivateKey, passphrase []byte) (record, error) {
	if db.find(k.Alias) != -1 {
		return k, errors.New("alias already in use")
	}
	pub := key.Public().(ed25519.PublicKey)
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		return k, err
	}
	k.Created = time.Now().UTC().Truncate(time.Second)
	fingerprint := ssh.FingerprintSHA256(public)
	if k.Fingerprint != "" && k.Fingerprint != fingerprint {
		return k, errors.New("private key does not match the expected fingerprint")
	}
	k.Fingerprint = fingerprint
	k.File = "id_ed25519_" + hex.EncodeToString(pub[:8])
	for _, other := range db.Keys {
		if other.Fingerprint == k.Fingerprint || other.File == k.File {
			return k, errors.New("that identity is already in the local inventory")
		}
	}
	comment := "sskeys-" + k.Alias
	var pemKey *pem.Block
	if len(passphrase) > 0 {
		pemKey, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, passphrase)
	} else {
		pemKey, err = ssh.MarshalPrivateKey(key, comment)
	}
	if err != nil {
		return k, err
	}
	defer clear(pemKey.Bytes)
	path := k.host(a.dir).IdentityFile
	encoded := pem.EncodeToMemory(pemKey)
	defer clear(encoded)
	if err := private.Create(path, encoded); err != nil {
		return k, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))) + " " + comment + "\n"
	if err := private.Create(path+".pub", []byte(line)); err != nil {
		return k, errors.Join(err, os.Remove(path))
	}
	db.Keys = append(db.Keys, k)
	if err := a.commit(db); err != nil {
		return k, errors.Join(err, os.Remove(path+".pub"), os.Remove(path))
	}
	return k, nil
}

// publicLine refuses to print arbitrary file contents, including a private
// key copied over a .pub file or a different public key.
func (a *app) publicLine(k record) (string, error) {
	data, err := private.Read(k.host(a.dir).IdentityFile + ".pub")
	if err != nil {
		return "", err
	}
	key, _, opts, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(opts) > 0 || len(rest) > 0 || key.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(key) != k.Fingerprint {
		return "", errors.New("public key does not match its saved fingerprint")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " sskeys-" + k.Alias, nil
}

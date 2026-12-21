package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/identity"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// A record indexes a pair of local files. Never serialize private key bytes
// or passphrases into the inventory.
type record struct {
	Alias        string        `json:"alias"`
	Purpose      string        `json:"purpose"`
	Host         string        `json:"host"`
	User         string        `json:"user"`
	Port         int           `json:"port"`
	Jump         string        `json:"proxyJump,omitempty"`
	Repo         string        `json:"repository,omitempty"`
	Write        bool          `json:"writeAccessRequested,omitempty"`
	File         string        `json:"identityFile"`
	Fingerprint  string        `json:"fingerprint"`
	Created      time.Time     `json:"createdAt"`
	Default      bool          `json:"defaultGitHub,omitempty"`
	Archived     bool          `json:"archived,omitempty"`
	Destinations []destination `json:"destinations,omitempty"`
	Unmanaged    bool          `json:"unmanaged,omitempty"`
	Sync         string        `json:"sync,omitempty"`
	Fallback     bool          `json:"fallback,omitempty"`
	DefaultAlias string        `json:"defaultAlias,omitempty"`
}

type inventory struct {
	Schema int      `json:"schema"`
	Keys   []record `json:"keys"`
}

var keyName = regexp.MustCompile("^id_(ed25519_[0-9a-f]{16}|ssh_[0-9a-f]{32})$")

func (r record) host(dir string) sshconfig.Host {
	if r.Purpose == "github-account" {
		r.Host, r.User, r.Port = "github.com", "git", 22
	}
	return sshconfig.Host{Alias: r.Alias, DefaultGitHub: r.Default, HostName: r.Host, User: r.User, Port: r.Port,
		ProxyJump: r.Jump, IdentityFile: filepath.Join(dir, r.File)}
}

func (r record) target() string {
	if r.Purpose == "local" {
		return "Local key, no destination"
	}
	if r.Purpose == "github-account" {
		label := "GitHub @" + r.User
		if r.Default {
			label += " (default)"
		}
		return label
	}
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
		if !k.Archived && k.hasAlias(alias) {
			return i
		}
	}
	return -1
}

// validate checks local records before they can influence paths, exports or
// commands. An active alias must identify exactly one key, ignoring case.
func (db inventory) validate(dir string) error {
	if (db.Schema != 1 && db.Schema != 2) || db.Keys == nil {
		return errors.New("unsupported or incomplete keys.json")
	}
	files := make(map[string]bool)
	seen := map[string]bool{}
	hasDefault := false
	hasFallback := false
	jumps := make(map[string]string)
	for _, k := range db.Keys {
		if !keyName.MatchString(k.File) || files[k.File] || k.Created.IsZero() || !validFingerprint.MatchString(k.Fingerprint) {
			return errors.New("invalid key record in keys.json")
		}
		files[k.File] = true
		if seen[k.Fingerprint] {
			return errors.New("duplicate key fingerprint in keys.json")
		}
		seen[k.Fingerprint] = true
		if k.Fallback {
			if hasFallback || k.Archived || (k.Purpose != "server" && k.Purpose != "local") {
				return errors.New("invalid default SSH identity")
			}
			hasFallback = true
		}
		if k.Default || k.DefaultAlias != "" {
			selected := k.Alias
			if k.DefaultAlias != "" {
				selected = k.DefaultAlias
			}
			if hasDefault || k.Archived || k.Unmanaged || !k.hasAlias(selected) || k.at(selected).Purpose != "github-account" || k.Default && k.DefaultAlias != "" {
				return errors.New("invalid default GitHub identity")
			}
			hasDefault = true
		}
		if k.Sync != "" && k.Sync != syncLocal && k.Sync != syncAsk && k.Sync != syncBox {
			return errors.New("invalid sync preference in keys.json")
		}
		if len(k.Destinations) > maxDestinations || len(k.Destinations) > 0 && k.Purpose == "local" {
			return errors.New("invalid destination count in keys.json")
		}
		names := make(map[string]bool)
		for n, target := range k.targets() {
			if err := target.validateTarget(dir); err != nil {
				return err
			}
			id := strings.ToLower(target.Alias)
			_, active := jumps[id]
			if names[id] || !k.Archived && active || n > 0 && target.Purpose == "local" {
				return errors.New("duplicate or invalid SSH destination in keys.json")
			}
			names[id] = true
			if !k.Archived {
				jumps[id] = strings.ToLower(target.Jump)
			}
		}
	}
	return sshconfig.CheckJumps(jumps)
}

// validateTarget applies the same destination rules to local and restored keys.
func (k record) validateTarget(dir string) error {
	if k.Purpose == "local" {
		if k.Host != "" || k.Port != 0 || k.User != "" || k.Jump != "" || k.Repo != "" || k.Write {
			return errors.New("unexpected destination on local key")
		}
		return sshconfig.CheckAlias(k.Alias)
	}
	if err := sshconfig.Validate(k.host(dir)); err != nil {
		return err
	}
	switch k.Purpose {
	case "github":
		name, err := parseRepo(k.Repo)
		if err != nil || name != k.Repo || k.Host != "github.com" || k.Port != 22 || k.User != "git" || k.Jump != "" {
			return errors.New("invalid GitHub key settings")
		}
	case "github-account":
		if !sshconfig.GitHubUser(k.User) || k.Host != "" || k.Port != 0 || k.Jump != "" || k.Repo != "" || k.Write {
			return errors.New("invalid GitHub account settings")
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
	for _, k := range db.allTargets() {
		if !k.Archived && !k.Unmanaged && k.Purpose != "local" {
			hosts = append(hosts, k.host(dir))
		}
	}
	for _, k := range db.Keys {
		if k.Fallback {
			hosts = append(hosts, sshconfig.Host{Fallback: true, IdentityFile: k.host(dir).IdentityFile})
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
	db.Schema = 2
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= 4<<20 {
		return errors.New("local inventory would exceed 4 MiB")
	}
	if err = private.Write(path, append(data, '\n')); err != nil {
		return err
	}
	var before inventory
	if (old == nil || json.Unmarshal(old, &before) == nil) && slices.Equal(before.hosts(a.dir), db.hosts(a.dir)) {
		return nil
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
func (a *app) saveKey(db inventory, k record, key crypto.Signer, passphrase []byte) (record, error) {
	if db.find(k.Alias) != -1 {
		return k, errors.New("alias already in use")
	}
	pub := key.Public()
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
	k.File = identity.FileName(public)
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
	if err != nil || len(opts) > 0 || len(rest) > 0 || ssh.FingerprintSHA256(key) != k.Fingerprint {
		return "", errors.New("public key does not match its saved fingerprint")
	}
	if _, err := identity.Public(key); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " sskeys-" + k.Alias, nil
}

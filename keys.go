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

// hosts also validates the inventory on read, before it can influence paths,
// SSH directives or Git commands.
func (db inventory) hosts(dir string) ([]sshconfig.Host, error) {
	if db.Schema != 1 || db.Keys == nil {
		return nil, errors.New("unsupported or incomplete keys.json")
	}
	seen := make(map[string]bool)
	var hosts []sshconfig.Host
	for _, k := range db.Keys {
		h := k.host(dir)
		if err := sshconfig.Validate(h); err != nil {
			return nil, err
		}
		if !keyName.MatchString(k.File) || seen[k.File] || k.Created.IsZero() || !validFingerprint.MatchString(k.Fingerprint) {
			return nil, errors.New("invalid key record in keys.json")
		}
		seen[k.File] = true
		switch k.Purpose {
		case "github":
			name, err := parseRepo(k.Repo)
			if err != nil || name != k.Repo || k.Host != "github.com" || k.Port != 22 || k.User != "git" || k.Jump != "" {
				return nil, errors.New("invalid GitHub record in keys.json")
			}
		case "server":
			if k.Repo != "" || k.Write {
				return nil, errors.New("invalid server record in keys.json")
			}
		default:
			return nil, errors.New("unsupported key purpose in keys.json")
		}
		if !k.Archived {
			hosts = append(hosts, h)
		}
	}
	return hosts, nil
}

var validFingerprint = regexp.MustCompile("^SHA256:[A-Za-z0-9+/]{43}$")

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
	_, err = db.hosts(a.dir)
	return db, err
}

// commit stages metadata before rendering the managed SSH block. If OpenSSH
// config cannot be replaced, restore the old inventory under the same lock.
func (a *app) commit(db inventory) error {
	hosts, err := db.hosts(a.dir)
	if err != nil {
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
	if err = sshconfig.Apply(filepath.Join(a.home, ".ssh"), hosts); err != nil {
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

func (a *app) create(db inventory, k record, passphrase []byte) (record, error) {
	if db.find(k.Alias) != -1 {
		return k, errors.New("alias already in use")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return k, err
	}
	defer clear(key)
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		return k, err
	}
	k.Created = time.Now().UTC().Truncate(time.Second)
	k.Fingerprint = ssh.FingerprintSHA256(public)
	k.File = "id_ed25519_" + hex.EncodeToString(pub[:8])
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
	path := k.host(a.dir).IdentityFile
	if err := private.Create(path, pem.EncodeToMemory(pemKey)); err != nil {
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

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// unlockSSH verifies the private file against its inventory entry. A
// passphrase is requested only if the local OpenSSH file actually needs one.
func unlockSSH(raw, pass []byte, fingerprint string) (ed25519.PrivateKey, error) {
	var parsed any
	var err error
	if len(pass) == 0 {
		parsed, err = ssh.ParseRawPrivateKey(raw)
	} else {
		parsed, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, pass)
	}
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		return nil, protected
	}
	key, ok := parsed.(*ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("could not unlock this SSH key, check its passphrase")
	}
	pub, err := ssh.NewPublicKey((*key).Public())
	if err != nil || ssh.FingerprintSHA256(pub) != fingerprint {
		clear(*key)
		return nil, errors.New("private file does not match this identity")
	}
	return *key, nil
}

func (a *app) encryptLocal(s syncStep, pass []byte) (box.Secret, error) {
	k := s.local
	raw, err := private.Read(k.host(a.dir).IdentityFile)
	if err != nil {
		return box.Secret{}, err
	}
	defer clear(raw)
	if digest(raw) != s.fileHash {
		return box.Secret{}, errors.New("private file changed after preview")
	}
	key, err := unlockSSH(raw, pass, k.Fingerprint)
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		pass, err = a.secret("SSH passphrase for "+k.Alias+" (hidden)", false)
		if err != nil {
			return box.Secret{}, err
		}
		defer clear(pass)
		key, err = unlockSSH(raw, pass, k.Fingerprint)
	}
	if err != nil {
		return box.Secret{}, err
	}
	defer clear(key)
	return a.client.Seal(k.Fingerprint, key, box.Material{PrivateKey: string(raw), Passphrase: string(pass), CreatedAt: k.Created})
}

// checkExisting prevents a restore from overwriting a different identity
// placed at the old path, even if keys.json and the public file still match.
func checkExisting(data []byte, fingerprint string) error {
	key, err := unlockSSH(data, nil, fingerprint)
	defer clear(key)
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) && protected.PublicKey != nil && ssh.FingerprintSHA256(protected.PublicKey) == fingerprint {
		return nil
	}
	return err
}

// installMaterial reserves fresh paths for new keys. Replacing the protected
// encoding of an existing identity requires a separate explicit confirmation.
// A failed inventory/config commit rolls back files written by this operation.
func (a *app) installMaterial(db *inventory, s syncStep, k record, m box.Material) error {
	path := k.host(a.dir).IdentityFile
	raw := []byte(m.PrivateKey)
	defer clear(raw)
	old, err := private.Read(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	defer clear(old)
	if err == nil {
		if s.local.File == "" || digest(old) != s.fileHash {
			return errors.New("local key file appeared or changed after preview")
		}
		if err := checkExisting(old, k.Fingerprint); err != nil {
			return err
		}
	} else if s.fileHash != "" {
		return errors.New("local private key disappeared after preview")
	}
	pub, err := private.Read(path + ".pub")
	newPublic := os.IsNotExist(err)
	if !newPublic {
		if err != nil {
			return err
		}
		if s.local.File == "" {
			return errors.New("public key path is already occupied")
		}
		if _, err := a.publicLine(k); err != nil {
			return err
		}
	}
	replace := old != nil && digest(raw) != s.fileHash
	if replace {
		yes, err := a.confirm("Replace the local private file and SSH passphrase for " + k.Alias + " with the Box copy?")
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("kept the local file")
		}
	}
	line := []byte(s.remote.PublicKey + " sskeys-" + k.Alias + "\n")
	var rollback []func() error
	undo := func(cause error) error {
		for i := len(rollback) - 1; i >= 0; i-- {
			cause = errors.Join(cause, rollback[i]())
		}
		return cause
	}
	if old == nil {
		if err := private.Create(path, raw); err != nil {
			return err
		}
		rollback = append(rollback, func() error { return os.Remove(path) })
	} else if replace {
		if hash, err := a.privateHash(s.local); err != nil || hash != s.fileHash {
			return errors.New("local key changed during confirmation")
		}
		if err := private.Write(path, raw); err != nil {
			return err
		}
		rollback = append(rollback, func() error { return private.Write(path, old) })
	}
	if newPublic {
		if err := private.Create(path+".pub", line); err != nil {
			return undo(err)
		}
		rollback = append(rollback, func() error { return os.Remove(path + ".pub") })
	} else if k.Alias != s.local.Alias {
		if err := private.Write(path+".pub", line); err != nil {
			return undo(err)
		}
		rollback = append(rollback, func() error { return private.Write(path+".pub", pub) })
	}
	next := inventory{Schema: 1, Keys: append([]record{}, db.Keys...)}
	if s.local.File == "" {
		next.Keys = append(next.Keys, k)
	} else {
		for i, existing := range next.Keys {
			if existing.Fingerprint == k.Fingerprint {
				next.Keys[i] = k
				break
			}
		}
	}
	if err := a.commit(next); err != nil {
		return undo(err)
	}
	*db = next
	return nil
}

// pullKey verifies a fresh encrypted record at the version shown in the
// preview. File names are derived locally, never accepted from the network.
func (a *app) pullKey(db *inventory, s syncStep) (syncMark, error) {
	r := s.remote
	secret, err := a.client.Read(a.ctx, r.ID, r.Version)
	if err != nil {
		return syncMark{}, err
	}
	m, err := a.client.Open(r.Fingerprint, r.PublicKey, secret)
	if err != nil {
		return syncMark{}, err
	}
	k := fromBox(r)
	k.Created = m.CreatedAt
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PublicKey))
	if err != nil {
		return syncMark{}, errors.New("invalid public identity")
	}
	public, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return syncMark{}, errors.New("expected an SSH public key")
	}
	identity, ok := public.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(identity) != ed25519.PublicKeySize {
		return syncMark{}, errors.New("expected an Ed25519 identity")
	}
	k.File = "id_ed25519_" + hex.EncodeToString(identity[:8])
	if s.local.File != "" {
		k.File = s.local.File
	}
	if s.jumpFingerprint != "" {
		var jump string
		for _, item := range db.Keys {
			if item.Fingerprint == s.jumpFingerprint && !item.Archived {
				jump = item.Alias
				break
			}
		}
		if jump == "" {
			return syncMark{}, fmt.Errorf("restore the matching jump host %s first", k.Jump)
		}
		if !strings.EqualFold(k.Jump, jump) {
			yes, err := a.confirm("Use the same jump identity under its local alias " + jump + " for " + k.Alias + "?")
			if err != nil {
				return syncMark{}, err
			}
			if !yes {
				return syncMark{}, errors.New("skipped the changed jump alias")
			}
			k.Jump = jump
		}
	}
	if err := k.validateTarget(a.dir); err != nil {
		return syncMark{}, err
	}
	for _, other := range db.Keys {
		if other.Fingerprint == k.Fingerprint {
			continue
		}
		if other.File == k.File {
			return syncMark{}, errors.New("a different key uses the same path")
		}
		if !other.Archived && s.local.File != "" && strings.EqualFold(other.Jump, s.local.Alias) && (k.Archived || !strings.EqualFold(k.Alias, s.local.Alias)) {
			return syncMark{}, fmt.Errorf("%s still uses this jump host", other.Alias)
		}
	}
	if i := db.find(k.Alias); !k.Archived && i >= 0 && db.Keys[i].Fingerprint != k.Fingerprint {
		field("Alias taken", k.Alias+" belongs to another local key")
		alias, err := a.ask("Choose a different local alias (Enter to skip)", "")
		if err != nil {
			return syncMark{}, err
		}
		if alias == "" {
			return syncMark{}, errors.New("skipped duplicate alias")
		}
		if err := sshconfig.CheckAlias(alias); err != nil {
			return syncMark{}, err
		}
		k.Alias = alias
		if err := k.validateTarget(a.dir); err != nil {
			return syncMark{}, err
		}
	}
	if err := a.installMaterial(db, s, k, m); err != nil {
		return syncMark{}, err
	}
	return syncMark{ID: r.ID, VaultID: r.VaultID, Metadata: settingsHash(fromBox(r)), File: digest([]byte(m.PrivateKey))}, nil
}

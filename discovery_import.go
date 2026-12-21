package main

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/50UM3N/sskeys/internal/discovery"
	"github.com/50UM3N/sskeys/internal/identity"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// importFile unlocks exactly one selection, derives the fingerprint from
// the private key and asks for consent before writing any key or metadata.
func (a *app) importFile(source *discovery.Source, file discovery.Candidate, policy string) (record, []record, error) {
	name := file.Name
	if filepath.IsAbs(name) {
		picked, err := discovery.Open(filepath.Dir(name))
		if err != nil {
			return record{}, nil, err
		}
		defer picked.Close()
		source, name = picked, filepath.Base(name)
	}
	if source == nil {
		return record{}, nil, errors.New("choose a local private key")
	}
	raw, err := source.Key(name)
	if err != nil {
		return record{}, nil, err
	}
	defer clear(raw)
	if _, err = singlePrivateKey(raw); err != nil {
		return record{}, nil, err
	}
	signer, err := identity.Parse(raw, nil, "")
	var protected *ssh.PassphraseMissingError
	var pass []byte
	if errors.As(err, &protected) {
		pass, err = a.secret("Existing SSH passphrase (hidden)", false)
		if err != nil {
			return record{}, nil, err
		}
		defer clear(pass)
		signer, err = identity.Parse(raw, pass, "")
	}
	if err != nil {
		return record{}, nil, err
	}
	defer identity.Clear(signer)
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return record{}, nil, err
	}
	fingerprint := ssh.FingerprintSHA256(pub)
	field("Fingerprint", fingerprint)
	db, err := a.load()
	if err != nil {
		return record{}, nil, err
	}
	k := record{Fingerprint: fingerprint, Sync: policy, Unmanaged: true}
	index := slices.IndexFunc(db.Keys, func(other record) bool { return other.Fingerprint == fingerprint })
	if index >= 0 {
		k = db.Keys[index]
		if k.Archived {
			return record{}, nil, errors.New("this identity is archived, its files were left unchanged")
		}
		if _, err = a.publicLine(k); err != nil {
			return record{}, nil, err
		}
		saved, err := private.Read(k.host(a.dir).IdentityFile)
		if err != nil {
			return record{}, nil, errors.New("cannot read the existing private copy, restore it before attaching destinations")
		}
		err = checkExisting(saved, k.Fingerprint)
		clear(saved)
		if err != nil {
			return record{}, nil, errors.New("existing private copy does not match this identity, restore it before attaching destinations")
		}
		field("Already in", k.Alias+"   "+k.policyLabel())
		fmt.Println("  Keep the existing private copy. The preference applies to all its destinations.")
		k.Destinations = slices.Clone(k.Destinations)
		k.Sync = policy
	}
	if len(file.Targets) == 0 && index < 0 {
		suggest := filepath.Base(name)
		if sshconfig.CheckAlias(suggest) != nil || db.find(suggest) != -1 {
			suggest = ""
		}
		k.Alias, err = a.checked("Local key alias", suggest, func(alias string) error {
			if db.find(alias) != -1 {
				return errors.New("alias already in use")
			}
			return sshconfig.CheckAlias(alias)
		})
		if err != nil {
			return record{}, nil, err
		}
		k.Purpose = "local"
	}
	aliases, err := a.mergeTargets(db, &k, file.Targets)
	if err != nil {
		return record{}, nil, err
	}
	if index >= 0 && reflect.DeepEqual(k, db.Keys[index]) && policy != syncBox {
		fmt.Println("  Already imported. No changes.")
		return k, nil, nil
	}
	if index >= 0 && !k.Unmanaged && (len(k.Destinations) != len(db.Keys[index].Destinations) || k.Alias != db.Keys[index].Alias || k.Purpose != db.Keys[index].Purpose) {
		return record{}, nil, errors.New("this key already manages OpenSSH aliases, use Manage identities to link another server or turn off managed aliases first")
	}
	for _, item := range k.targets() {
		field(item.Alias, item.target())
	}
	field("Box policy", k.policyLabel())
	prompt := "Apply these changes to the existing identity?"
	if index < 0 {
		prompt = "Save an independent copy with the same passphrase?"
		if len(pass) == 0 {
			prompt = "Save an independent copy without a passphrase?"
		}
	}
	yes, err := a.confirm(prompt)
	if err != nil || !yes {
		return record{}, nil, err
	}
	k, err = a.saveDiscovery(db, index, k, signer, pass)
	if err != nil {
		return record{}, nil, err
	}
	field("Saved", k.Alias+"   "+k.policyLabel())
	var checks []record
	for _, alias := range aliases {
		checks = append(checks, k.at(alias))
	}
	return k, checks, nil
}

// Refuse a concurrent edit between selection and commit. A duplicate
// fingerprint updates only the existing inventory row, never its files.
func (a *app) saveDiscovery(snapshot inventory, index int, k record, signer crypto.Signer, pass []byte) (record, error) {
	lock, err := a.lock()
	if err != nil {
		return record{}, err
	}
	defer lock.Close()
	db, err := a.load()
	if err != nil {
		return record{}, err
	}
	if !reflect.DeepEqual(snapshot, db) {
		return record{}, errors.New("inventory changed during import, review the setup again")
	}
	if index < 0 {
		return a.saveKey(db, k, signer, pass)
	}
	db.Keys[index] = k
	return k, a.commit(db)
}

// mergeTargets can append to a previous import without losing existing
// destinations or changing the destination behind a familiar alias.
func (a *app) mergeTargets(db inventory, k *record, targets []discovery.Target) ([]string, error) {
	var aliases []string
	for _, t := range targets {
		d, err := a.mapDestination(t)
		if err != nil {
			return nil, err
		}
		if old, ok := db.lookup(d.Alias); ok && old.Fingerprint != k.Fingerprint {
			return nil, fmt.Errorf("alias %s already uses a different key", d.Alias)
		}
		switch {
		case k.Alias == "" || k.Purpose == "local":
			k.setPrimary(d)
		case k.hasAlias(d.Alias):
			if k.at(d.Alias).destination() != d {
				return nil, fmt.Errorf("%s has different settings, review it in Edit destination", d.Alias)
			}
		case len(k.Destinations) >= maxDestinations:
			return nil, fmt.Errorf("select at most %d destinations per identity", maxDestinations+1)
		default:
			k.Destinations = append(k.Destinations, d)
		}
		aliases = append(aliases, d.Alias)
	}
	return aliases, nil
}

// An SSH config alone cannot distinguish a GitHub account from a deploy
// key. Ask for the identity, and never guess a repository or login.
func (a *app) mapDestination(t discovery.Target) (destination, error) {
	d := destination{Alias: t.Alias, Purpose: "server", Host: t.Host, User: t.User, Port: t.Port, Jump: t.Jump}
	var err error
	if sshconfig.CheckAlias(d.Alias) != nil {
		d.Alias, err = a.checked("Separate alias for "+t.Alias, "", sshconfig.CheckAlias)
		if err != nil {
			return destination{}, err
		}
	}
	if strings.EqualFold(t.Host, "github.com") && (t.User == "git" || t.User == "") && t.Port == 22 && t.Jump == "" {
		value, err := a.ask(d.Alias+"   [1] GitHub account   [2] Deploy a repository", "")
		if err != nil {
			return destination{}, err
		}
		k := record{Alias: d.Alias}
		switch value {
		case "1":
			k.Purpose = "github-account"
		case "2":
			k.Purpose = "github"
		default:
			return destination{}, errors.New("choose 1 for an account or 2 for deployment")
		}
		if err = a.githubDetails(&k); err != nil {
			return destination{}, err
		}
		if k.Purpose == "github" {
			k.Write, err = a.confirm("Will this deployment need push access?")
		}
		return k.destination(), err
	}
	if d.User == "" {
		d.User, err = a.checked("Login for "+d.Alias, "", sshconfig.CheckUser)
	}
	return d, err
}

// Wait until all selected keys have been copied so an imported jump host
// can be used even when the dependent alias was listed first.
func (a *app) verifyImported(targets []record) error {
	ok, err := a.confirm(fmt.Sprintf("Verify %d selected destination(s) from this machine now?", len(targets)))
	if err != nil || !ok {
		return err
	}
	db, err := a.load()
	if err != nil {
		return err
	}
	for _, k := range targets {
		current, exists := db.lookup(k.Alias)
		if !exists || current.Fingerprint != k.Fingerprint || current.destination() != k.destination() {
			return errors.New("destination changed during import, verify again from the menu")
		}
		if err := a.verifyOne(db, current, nil, "", true); err != nil {
			if errors.Is(err, errCancelled) || errors.Is(err, io.EOF) || a.ctx.Err() != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "  Kept locally:", k.Alias, err)
		}
	}
	return nil
}

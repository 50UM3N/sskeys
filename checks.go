package main

import (
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/identity"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/verify"
	"golang.org/x/crypto/ssh"
)

// readSigner never falls back to the user's agent, password or another
// identity. A background refresh cannot ask for a passphrase.
func (a *app) readSigner(k record, pass []byte, interactive bool) (crypto.Signer, error) {
	if _, err := a.publicLine(k); err != nil {
		return nil, err
	}
	raw, err := private.Read(k.host(a.dir).IdentityFile)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key, err := identity.Parse(raw, pass, k.Fingerprint)
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		if !interactive {
			return nil, errors.New("protected key, verify interactively")
		}
		phrase, err := a.secret("Passphrase for "+k.Alias+" (hidden)", false)
		if err != nil {
			return nil, err
		}
		defer clear(phrase)
		return identity.Parse(raw, phrase, k.Fingerprint)
	}
	return key, err
}

func (a *app) trustHost(host, fingerprint string) bool {
	field("New host", host)
	field("Fingerprint", fingerprint)
	fmt.Println("  Compare this with the server console or a trusted administrator.")
	ok, err := a.confirm("Does it match? Trust and save this host in known_hosts?")
	return err == nil && ok
}

// probe accepts an in-memory signer for a candidate import. A jump can
// only name a locally managed, validated server identity.
func (a *app) probe(db inventory, k record, key crypto.Signer, repo string, interactive bool) (verify.Result, error) {
	req := verify.Request{Context: a.ctx, SSHDir: filepath.Join(a.home, ".ssh")}
	if interactive {
		req.Confirm = a.trustHost
	}
	target := func(k record, key crypto.Signer) (verify.Target, error) {
		signer, err := ssh.NewSignerFromKey(key)
		h := k.host(a.dir)
		return verify.Target{Host: h.HostName, Port: h.Port, User: k.User, Purpose: k.Purpose, Repository: k.Repo, Signer: signer}, err
	}
	var err error
	req.Target, err = target(k, key)
	if err != nil {
		return verify.Result{}, err
	}
	if repo != "" {
		req.Target.Repository = repo
	}
	jumps, err := db.jumpRoute(k)
	if err != nil {
		return verify.Result{}, err
	}
	for _, jump := range jumps {
		signer, err := a.readSigner(jump, nil, interactive)
		if err != nil {
			return verify.Result{}, err
		}
		defer identity.Clear(signer)
		t, err := target(jump, signer)
		if err != nil {
			return verify.Result{}, err
		}
		req.Jumps = append(req.Jumps, t)
	}
	slices.Reverse(req.Jumps)
	field("Checking", k.Alias+"   "+k.target())
	result := verify.Check(req)
	if err := a.ctx.Err(); err != nil {
		return verify.Result{}, err
	}
	style := caution
	if result.Status == "verified" {
		style = good
	}
	field(paint(style, checkLabels[result.Status]), result.Message)
	return result, nil
}

// verifyOne treats an optional account repository check independently.
// A missing repository permission cannot invalidate an account identity.
func (a *app) verifyOne(db inventory, k record, pass []byte, repo string, interactive bool) error {
	if k.Archived || k.Purpose == "local" {
		return errors.New("select an active key with a destination")
	}
	key, err := a.readSigner(k, pass, interactive)
	if err != nil {
		return err
	}
	defer identity.Clear(key)
	result, err := a.probe(db, k, key, repo, interactive)
	if err != nil {
		return err
	}
	if repo == "" && (interactive || result.Status != "unverified") {
		if err := a.recordCheck(k, db.checkTarget(k), result.Status, time.Now()); err != nil {
			return err
		}
	}
	if result.Status != "verified" {
		return errors.New("access could not be verified")
	}
	if interactive {
		if repo != "" {
			field("Clone", "git clone git@"+k.Alias+":"+repo+".git")
		} else {
			a.commands(k)
		}
	}
	return nil
}

func (a *app) verifyCommand(alias, repo string) error {
	db, err := a.load()
	if err != nil {
		return err
	}
	if alias == "--all" {
		failed, count := 0, 0
		for _, k := range db.allTargets() {
			if k.Archived || k.Purpose == "local" {
				continue
			}
			count++
			if err := a.verifyOne(db, k, nil, "", true); err != nil {
				if errors.Is(err, errCancelled) || a.ctx.Err() != nil {
					return err
				}
				failed++
				fmt.Fprintln(os.Stderr, " ", k.Alias, err)
			}
		}
		fmt.Printf("  %d verified, %d need attention\n", count-failed, failed)
		if failed > 0 {
			return errors.New("some checks did not pass")
		}
		return nil
	}
	k, ok := db.lookup(alias)
	if !ok {
		return errors.New("choose an active SSH alias")
	}
	if repo != "" {
		if k.Purpose != "github-account" {
			return errors.New("repository tests require a GitHub account key")
		}
		repo, err = parseRepo(repo)
		if err != nil {
			return err
		}
	}
	return a.verifyOne(db, k, nil, repo, true)
}

// afterSave runs outside the inventory lock. Declining a test never prevents
// an independent encrypted backup, and a failed test keeps the generated key.
func (a *app) afterSave(k record, pass []byte, created bool) {
	if !a.tty {
		return
	}
	db, err := a.load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if !k.Archived && k.Purpose != "local" {
		prompt := "Verify the saved destination now?"
		if created {
			prompt = "Have you installed the public key? Verify access now?"
		}
		yes, err := a.confirm(prompt)
		if err != nil {
			return
		}
		for yes {
			err = a.verifyOne(db, k, pass, "", true)
			if err == nil {
				if k.Purpose == "github-account" && created {
					if err := a.setDefault(k.Alias); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
				}
				break
			}
			if errors.Is(err, errCancelled) || a.ctx.Err() != nil {
				return
			}
			fmt.Fprintln(os.Stderr, " ", err)
			choice, err := a.ask("[R] Retry   [S] Show public key   [E] Edit   [Enter] Later", "")
			if err != nil {
				return
			}
			switch strings.ToLower(choice) {
			case "r":
				continue
			case "s":
				if err := a.setup(k, false); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
				yes, _ = a.confirm("Retry verification?")
			case "e":
				if err := a.withKey("edit", []string{k.Alias}); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
				return
			default:
				yes = false
			}
		}
	}
	a.offerUpload(k, pass)
}

// jumpRoute follows local aliases only, beginning at the destination.
func (db inventory) jumpRoute(k record) ([]record, error) {
	var route []record
	if k.Jump == "" {
		return nil, nil
	}
	seen := map[string]bool{strings.ToLower(k.Alias): true}
	for next := k.Jump; next != ""; {
		jump, ok := db.lookup(next)
		if !ok || jump.Purpose != "server" {
			return nil, errors.New("verification needs a managed server key for jump " + next)
		}
		id := strings.ToLower(jump.Alias)
		if seen[id] || len(route) >= 8 {
			return nil, errors.New("cyclic or excessive jump chain")
		}
		seen[id] = true
		route = append(route, jump)
		next = jump.Jump
	}
	return route, nil
}

// checkTarget binds results to every identity and address on the route.
// Changing a jump invalidates even an otherwise unchanged server check.
func (db inventory) checkTarget(k record) string {
	route, err := db.jumpRoute(k)
	if err != nil {
		return ""
	}
	hash := settingsHash(k.project(k.destination()))
	for _, jump := range route {
		hash = digest([]byte(hash + settingsHash(jump)))
	}
	return hash
}

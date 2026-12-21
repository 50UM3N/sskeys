package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/50UM3N/sskeys/internal/box"
)

// migrateBox transfers one verified identity at a time between independent
// accounts. Neither server receives the other's password or encryption key.
// The source and the local SSH inventory stay untouched.
func (a *app) migrateBox() error {
	heading("Copy to a replacement Box")
	field("Source", a.server.Login+" @ "+a.server.endpoint())
	fmt.Println("  Both servers must be reachable. For a server at the same address,")
	fmt.Println("  restore locally first, then connect to the replacement and back up.")
	source, err := a.client.List(a.ctx)
	if err != nil {
		return err
	}
	db, err := a.load()
	if err != nil {
		return err
	}
	exclude := make(map[string]bool)
	for _, k := range db.Keys {
		if k.Sync == syncLocal {
			exclude[k.Fingerprint] = true
		}
	}
	var keys []box.Key
	for _, k := range source {
		if k.HasVault && exclude[k.Fingerprint] {
			field("Local only", k.Alias+"   Excluded from copy")
		} else if k.HasVault {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return errors.New("no eligible encrypted keys to copy")
	}
	fmt.Printf("  %d eligible keys in your source vault, including archived keys.\n", len(keys))
	if a.selectBoxKeys || a.tty && len(keys) > 1 {
		var labels []string
		for _, key := range keys {
			labels = append(labels, describe(fromBox(key)))
		}
		chosen, err := a.selectRows("Choose identities to copy", labels)
		if err != nil {
			return err
		}
		picked := keys[:0]
		for i, key := range keys {
			if chosen[i] {
				picked = append(picked, key)
			}
		}
		keys = picked
	}
	settings, err := a.configureEndpoint(boxSettings{})
	if err != nil {
		return err
	}
	if settings.endpoint() == a.server.endpoint() {
		return errors.New("choose a different Box server")
	}
	target, err := a.verifyBox(&settings, false)
	if err != nil {
		return fmt.Errorf("replacement Box: %w", err)
	}
	defer target.Close()
	printCatalog(target.APIVersion)
	auth, err := a.authorize(target, settings, true, true)
	if err != nil {
		return err
	}
	clear(auth.token)
	settings = auth.settings
	if target.UserID == a.client.UserID {
		return errors.New("choose a different Box server")
	}
	if target.Scope != "full" {
		return errors.New("the destination needs full access to verify copied keys")
	}
	existing, err := target.List(a.ctx)
	if err != nil {
		return err
	}
	byID := map[string]box.Key{}
	for _, k := range existing {
		byID[k.Fingerprint] = k
	}
	var copies []box.Key
	for _, k := range keys {
		prior, exists := byID[k.Fingerprint]
		if exists {
			action, err := a.resolve(syncStep{local: fromBox(k), remote: prior, replaceSecret: true}, "Source", "Destination")
			if err != nil {
				return err
			}
			if action != uploadKey {
				continue
			}
		}
		field("Copy", describe(fromBox(k)))
		printLinked(fromBox(k))
		field("Fingerprint", k.Fingerprint)
		copies = append(copies, k)
	}
	if len(copies) == 0 {
		fmt.Println("  No copies selected.")
		return nil
	}
	field("Destination", settings.Login+" @ "+settings.endpoint())
	fmt.Println("  This copies SSH keys and their saved passphrases to the new vault.")
	fmt.Println("  The source, local files and saved connection will stay unchanged.")
	yes, err := a.confirm(fmt.Sprintf("Copy and verify %d keys?", len(copies)))
	if err != nil || !yes {
		return err
	}
	if err := a.client.CheckCompatibility(a.ctx); err != nil {
		return fmt.Errorf("source Box: %w", err)
	}
	if err := target.CheckCompatibility(a.ctx); err != nil {
		return fmt.Errorf("replacement Box: %w", err)
	}
	saved := make(map[string]string, len(copies))
	for _, k := range copies {
		if err := a.copyIdentity(k, byID[k.Fingerprint], target); err != nil {
			if errors.Is(err, box.ErrUpgrade) || errors.Is(err, box.ErrUnauthorized) || errors.Is(err, io.EOF) || a.ctx.Err() != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "  %s   %s\n", k.Alias, err)
			continue
		}
		saved[k.Fingerprint] = settingsHash(fromBox(k))
	}
	// A private read-back proves the key was copied. Also verify the
	// destination lists together, without one inventory request per key.
	after, err := target.List(a.ctx)
	if err != nil {
		return fmt.Errorf("could not verify destination settings: %w", err)
	}
	failures := len(copies)
	for _, k := range after {
		if expected, ok := saved[k.Fingerprint]; ok && k.HasVault && expected == settingsHash(fromBox(k)) {
			field("Verified", k.Alias)
			failures--
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d keys could not be verified, keep the original Box online", failures, len(copies))
	}
	fmt.Println("  Copy verified. Choose Configure to sign in to the replacement Box.")
	return nil
}

func (a *app) copyIdentity(k, prior box.Key, target *box.Client) error {
	secret, err := a.client.Read(a.ctx, k.ID, k.Version)
	if err != nil {
		return err
	}
	sealed, material, err := a.client.Reencrypt(target, k, secret)
	if err != nil {
		return err
	}
	id, version, _, err := target.Save(a.ctx, toBox(fromBox(k), k.PublicKey, prior), &sealed)
	if err != nil {
		return err
	}
	stored, err := target.Read(a.ctx, id, version)
	if err != nil {
		return err
	}
	copy, err := target.Open(k.Fingerprint, k.PublicKey, stored)
	if err != nil {
		return err
	}
	if copy.PrivateKey != material.PrivateKey || copy.Passphrase != material.Passphrase || !copy.CreatedAt.Equal(material.CreatedAt) {
		return errors.New("the destination did not return the expected key")
	}
	return nil
}

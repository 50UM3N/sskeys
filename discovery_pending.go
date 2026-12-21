package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/50UM3N/sskeys/internal/discovery"
	"github.com/50UM3N/sskeys/internal/private"
)

// Pending hosts have no fingerprint. Keep them out of keys.json, SSH
// configuration, connection checks and Box until a user attaches a key.
func (a *app) pendingTargets() ([]discovery.Target, error) {
	raw, err := private.Read(filepath.Join(a.dir, "pending-destinations.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var targets []discovery.Target
	if json.Unmarshal(raw, &targets) != nil || len(targets) > 1024 || slices.ContainsFunc(targets, func(t discovery.Target) bool { return !t.Valid() }) {
		return nil, errors.New("invalid pending SSH destinations")
	}
	return targets, nil
}

// changePending keeps only public destination fields. A failed or cancelled
// attachment cannot erase a pending entry from another session.
func (a *app) changePending(change []discovery.Target, add bool) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	targets, err := a.pendingTargets()
	if err != nil {
		return err
	}
	before := len(targets)
	if add {
		for _, item := range change {
			if !slices.Contains(targets, item) {
				targets = append(targets, item)
			}
		}
	} else {
		// A later scan can resolve a former default through an IdentityFile.
		// Retain a concurrently changed target with a different destination.
		resolved := make(map[discovery.Target]bool, len(change))
		for _, item := range change {
			item.Default = false
			resolved[item] = true
		}
		targets = slices.DeleteFunc(targets, func(t discovery.Target) bool {
			t.Default = false
			return resolved[t]
		})
	}
	if before == len(targets) {
		return nil
	}
	if len(targets) > 1024 {
		return errors.New("too many pending destinations, attach some before adding more")
	}
	data, err := json.MarshalIndent(targets, "", "  ")
	if err != nil {
		return err
	}
	return private.Write(filepath.Join(a.dir, "pending-destinations.json"), data)
}

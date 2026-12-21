package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/50UM3N/sskeys/internal/discovery"
)

// discoveryMenu is always explicit. No menu refresh, status command or
// background worker scans the user's directory or tries to unlock keys.
func (a *app) discoveryMenu() error {
	heading("Import an SSH setup")
	options := []menuAction{
		{"1", "auto", "Discover in ~/.ssh"},
		{"2", "config", "Read SSH config"},
		{"3", "file", "Import key file"},
		{"4", "folder", "Choose SSH folder"},
		{"5", "pending", "Attach missing keys"},
		{"0", "back", "Back"},
	}
	which, err := a.menuChoice([]commandGroup{{"Import", options}}, false)
	if err != nil {
		return err
	}
	switch which {
	case "", "0", "back", "q", "Q":
		return nil
	case "1", "2", "3", "4", "5":
	default:
		return errors.New("choose a listed import option")
	}

	var selected []discovery.Candidate
	var source *discovery.Source
	switch which {
	case "5":
		targets, err := a.pendingTargets()
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			fmt.Println("  No destinations waiting for a private key.")
			return nil
		}
		fmt.Println("  Choose destinations that use the same private key.")
		targets, err = a.pickTargets(targets)
		if err != nil {
			return err
		}
		selected = []discovery.Candidate{{Targets: targets, Missing: true}}
	case "3":
		path, err := a.importPath("Private key file")
		if err != nil {
			return err
		}
		source, err = discovery.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer source.Close()
		selected = []discovery.Candidate{{Name: filepath.Base(path)}}
	default:
		folder, config := filepath.Join(a.home, ".ssh"), "config"
		if which == "2" {
			path, err := a.importPath("SSH config file")
			if err != nil {
				return err
			}
			folder, config = filepath.Dir(path), filepath.Base(path)
		} else if which == "4" {
			folder, err = a.importPath("SSH directory")
			if err != nil {
				return err
			}
		}
		source, err = discovery.Open(folder)
		if err != nil {
			return err
		}
		defer source.Close()
		fmt.Println("  Only literal hosts and basic SSH settings are imported. Check dynamic rules manually.")
		fmt.Println("  Relative paths and ~/.ssh/ refer to the selected directory.")
		result, err := source.Scan(config, which != "2")
		if err != nil {
			return err
		}
		selected, err = a.pickFiles(result)
		if err != nil {
			return err
		}
	}

	var ready []discovery.Candidate
	groups := make(map[string]int)
	for _, file := range selected {
		if file.Missing {
			file, err = a.resolveMissing(file, source, which == "5")
			if err != nil {
				return err
			}
			if file.Name == "" {
				continue
			}
		}
		// Explicit and fallback selections can refer to the very same key.
		// Unlock it once and review the combined destinations before saving.
		if i, ok := groups[file.Name]; ok {
			ready[i].Targets = append(ready[i].Targets, file.Targets...)
		} else {
			groups[file.Name] = len(ready)
			ready = append(ready, file)
		}
	}
	if len(ready) == 0 {
		return nil
	}
	return a.importFiles(source, ready)
}

func (a *app) importPath(prompt string) (string, error) {
	path, err := a.ask(prompt, "")
	if err != nil {
		return "", err
	}
	path = strings.Trim(path, "\"")
	if path == "" {
		return "", errCancelled
	}
	if strings.HasPrefix(filepath.ToSlash(path), "~/") {
		path = filepath.Join(a.home, path[2:])
	}
	if strings.HasPrefix(filepath.ToSlash(path), "//") {
		return "", errors.New("choose a local file or directory")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("invalid local path")
	}
	return absolute, nil
}

func targetName(t discovery.Target) string {
	user := t.User
	if user == "" {
		user = "?"
	}
	label := fmt.Sprintf("%s   %s@%s port %d", t.Alias, user, t.Host, t.Port)
	if t.Jump != "" {
		label += " via " + t.Jump
	}
	if t.Default {
		label += "   [default?]"
	}
	return label
}

func (a *app) pickTargets(targets []discovery.Target) ([]discovery.Target, error) {
	rows := make([]string, len(targets))
	for i, t := range targets {
		rows[i] = targetName(t)
	}
	chosen, err := a.selectRows("Choose destinations", rows)
	if err != nil {
		return nil, err
	}
	var picked []discovery.Target
	for i, yes := range chosen {
		if yes {
			picked = append(picked, targets[i])
		}
	}
	return picked, nil
}

func (a *app) pickFiles(result discovery.Result) ([]discovery.Candidate, error) {
	for _, warning := range result.Warnings {
		field("Review", warning)
	}
	if len(result.Files) == 0 {
		return nil, errors.New("no matching hosts or candidate files, choose a private key file to import")
	}
	rows := make([]string, len(result.Files))
	for i, f := range result.Files {
		name := strconv.QuoteToASCII(f.Name)
		if f.Name == "" {
			name = "Choose a key"
		}
		if f.Missing {
			name += "   [missing or unresolved]"
		}
		switch len(f.Targets) {
		case 0:
			name += "   (unassigned)"
		case 1:
			name += "   " + targetName(f.Targets[0])
		default:
			name += fmt.Sprintf("   %d destinations", len(f.Targets))
		}
		rows[i] = name
	}
	fmt.Println("  Candidate names only. Only selected key files will be opened and validated.")
	chosen, err := a.selectRows("Choose keys and unresolved hosts", rows)
	if err != nil {
		return nil, err
	}
	var picked []discovery.Candidate
	for i, yes := range chosen {
		if !yes {
			continue
		}
		f := result.Files[i]
		field("Selected", rows[i])
		if len(f.Targets) > 1 {
			f.Targets, err = a.pickTargets(f.Targets)
			if err != nil {
				return nil, err
			}
		}
		if !f.Missing && slices.ContainsFunc(f.Targets, func(t discovery.Target) bool { return t.Default }) {
			fmt.Println("  Hosts marked [default?] have no explicit IdentityFile.")
			ok, err := a.confirm("Use this suggested default key for those hosts?")
			if err != nil {
				return nil, err
			}
			if !ok {
				var explicit []discovery.Target
				for _, target := range f.Targets {
					if !target.Default {
						explicit = append(explicit, target)
					}
				}
				if len(explicit) > 0 {
					picked = append(picked, discovery.Candidate{Name: f.Name, Targets: explicit})
				}
				f.Name = ""
				f.Missing = true
				f.Targets = slices.DeleteFunc(f.Targets, func(t discovery.Target) bool { return !t.Default })
			}
		}
		picked = append(picked, f)
	}
	return picked, nil
}

// resolveMissing never assumes a fallback for an unresolved IdentityFile.
// An explicitly supplied path is the only way to read outside the scan root.
func (a *app) resolveMissing(f discovery.Candidate, source *discovery.Source, pending bool) (discovery.Candidate, error) {
	heading("Attach a key")
	for _, t := range f.Targets {
		field("Destination", targetName(t))
	}
	f.Name = ""
	var candidates []string
	if source != nil {
		if len(f.Choices) > 0 {
			fmt.Println("  Several identities listed. Choose one available key.")
			candidates = source.Available(f.Choices)
		} else {
			candidates = source.DefaultKeys()
		}
		for i, path := range candidates {
			fmt.Printf("  [%d] %s\n", i+1, strconv.QuoteToASCII(path))
		}
	}
	if !pending {
		fmt.Println("  [S] Save destination details locally for later")
	}
	choice, err := a.ask("[F] Locate a private key   [Enter] Skip", "")
	if err != nil {
		return f, err
	}
	switch strings.ToLower(choice) {
	case "":
		return f, nil
	case "f":
		f.Name, err = a.importPath("Private key file")
	case "s":
		if pending {
			return f, errors.New("these destinations are already saved")
		}
		if err = a.changePending(f.Targets, true); err == nil {
			fmt.Println("  Saved locally. Use I then 5 to attach a private key later.")
		}
	default:
		i, e := strconv.Atoi(choice)
		if e != nil || i < 1 || i > len(candidates) {
			return f, errors.New("choose a listed key or action")
		}
		f.Name = candidates[i-1]
	}
	return f, err
}

// importFiles handles each selected file independently, releasing signers
// and passphrases before opening the next. Sync requires a second preview.
func (a *app) importFiles(source *discovery.Source, files []discovery.Candidate) error {
	heading("Import preferences")
	fmt.Println("  Existing files and host entries are preserved. Each fingerprint gets one private copy.")
	fmt.Println("  [1] Local only   [2] Ask before sync")
	canSync := !a.localOnly
	if s, e := a.boxSettings(); e != nil || s.Offline {
		canSync = false
	}
	if canSync {
		fmt.Println("  [3] Sync with Box and review backup now")
	}
	choice, err := a.ask("Choose for imported keys", "1")
	if err != nil {
		return err
	}
	policy := map[string]string{"1": syncLocal, "2": syncAsk, "3": syncBox}[choice]
	if policy == "" || policy == syncBox && !canSync {
		return errors.New("choose an available sync preference")
	}
	var syncIDs []string
	var checks []record
	var failures int
	for _, file := range files {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		field("Key file", strconv.QuoteToASCII(file.Name))
		k, targets, err := a.importFile(source, file, policy)
		if err != nil {
			if !a.tty || errors.Is(err, errCancelled) || a.ctx.Err() != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "  Import:", err)
			failures++
			continue
		}
		if k.Fingerprint == "" {
			continue
		}
		checks = append(checks, targets...)
		if len(file.Targets) > 0 {
			if err := a.changePending(file.Targets, false); err != nil {
				return err
			}
		}
		if k.Sync == syncBox && policy == syncBox && !slices.Contains(syncIDs, k.Fingerprint) {
			syncIDs = append(syncIDs, k.Fingerprint)
		}
	}
	if len(checks) > 0 {
		if err := a.verifyImported(checks); err != nil {
			return err
		}
	}
	if len(syncIDs) > 0 {
		fmt.Println("  Review only the selected identities. Box stores shared destinations and a private encrypted copy with any SSH passphrase.")
		if err := a.syncImported(syncIDs); err != nil {
			return err
		}
	}
	if failures != 0 {
		return fmt.Errorf("%d import(s) need review, completed copies remain local", failures)
	}
	return nil
}

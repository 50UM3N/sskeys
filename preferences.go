package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// identityPreferences applies policy to a fingerprint and connection changes
// to an alias. The user explicitly chooses whether to edit OpenSSH here.
func (a *app) identityPreferences() error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := a.load()
	if err != nil {
		return err
	}
	heading("Manage identities")
	if len(db.Keys) == 0 {
		fmt.Println("  Use I to import existing SSH identities first.")
		return nil
	}
	for _, key := range db.Keys {
		state := key.policyLabel()
		if key.Unmanaged {
			state += "   External config"
		}
		if key.Fallback {
			state += "   SSH default"
		}
		if key.Archived {
			state += "   Archived"
		}
		field(key.Alias, state)
		printLinked(key)
	}
	alias, err := a.ask("Choose an active alias (Enter to go back)", "")
	if err != nil || alias == "" {
		return err
	}
	i := db.find(alias)
	if i < 0 {
		return errors.New("choose an active alias")
	}
	k := &db.Keys[i]
	field("Identity", k.Alias+"   "+k.Fingerprint)
	for _, t := range k.targets() {
		field("Destination", describe(t))
	}
	manage := "Leave aliases to external SSH config"
	if k.Unmanaged {
		manage = "Enable sskeys aliases on this device"
	}
	fallback := "Use for SSH hosts without a named alias"
	if k.Fallback {
		fallback = "Clear the default SSH key"
	}
	items := []menuAction{
		{"1", "policy", "Change Box sync preference"},
		{"2", "add", "Link another server"},
		{"3", "remove", "Detach a destination"},
		{"4", "manage", manage},
		{"5", "fallback", fallback},
	}
	choice, err := a.menuChoice([]commandGroup{{"Identity settings", items}}, false)
	if err != nil || choice == "" || strings.EqualFold(choice, "q") {
		return err
	}
	switch choice {
	case "1", "policy":
		fmt.Println("  [1] Local only   [2] Ask before sync   [3] Sync with Box")
		v, err := a.ask("Apply to this key and all its destinations", "")
		if err != nil || v == "" {
			return err
		}
		policy := map[string]string{"1": syncLocal, "2": syncAsk, "3": syncBox}[v]
		if policy == "" {
			return errors.New("choose a listed sync preference")
		}
		k.Sync = policy
		field("Box", k.policyLabel())
		fmt.Println("  Existing Box backups stay in place. Use P or X to review changes.")
	case "2", "add":
		if len(k.Destinations) >= maxDestinations {
			return errors.New("this key already has 65 destinations")
		}
		t := record{Purpose: "server", Port: 22}
		t.Alias, err = a.checked("New server alias", "", func(s string) error {
			if db.find(s) >= 0 {
				return errors.New("alias already in use")
			}
			return sshconfig.CheckAlias(s)
		})
		if err != nil {
			return err
		}
		if err := a.serverDetails(&t); err != nil {
			return err
		}
		if k.Purpose == "local" {
			k.setPrimary(t.destination())
		} else {
			k.Destinations = append(k.Destinations, t.destination())
		}
		field("Link", describe(t))
		fmt.Println("  Verify the new alias with V. Use P or X to review sending it to Box.")
	case "3", "remove":
		if k.Purpose == "local" {
			return errors.New("this key has no destinations")
		}
		remove, err := a.ask("Alias to detach", "")
		if err != nil || remove == "" {
			return err
		}
		if !k.hasAlias(remove) {
			return errors.New("choose a destination of this identity")
		}
		for _, other := range db.allTargets() {
			if !other.Archived && strings.EqualFold(other.Jump, remove) {
				return fmt.Errorf("%s still uses this jump host", other.Alias)
			}
		}
		var remaining []destination
		for _, t := range k.targets() {
			if !strings.EqualFold(t.Alias, remove) {
				remaining = append(remaining, t.destination())
			}
		}
		if len(remaining) == 0 {
			k.setPrimary(destination{Alias: k.Alias, Purpose: "local"})
			fmt.Println("  This keeps the key and its alias without a destination.")
		} else {
			k.setPrimary(remaining[0])
			k.Destinations = remaining[1:]
		}
		k.Default, k.DefaultAlias, k.Fallback = false, "", false
		fmt.Println("  This clears any defaults on this key. Remote access stays unchanged.")
	case "4", "manage":
		k.Unmanaged = !k.Unmanaged
		if k.Unmanaged {
			k.Default, k.DefaultAlias, k.Fallback = false, "", false
			fmt.Println("  Remove this key's managed SSH entries and defaults. Existing external entries stay in place.")
		} else {
			fmt.Println("  Write managed aliases referencing your local copy. Conflicting external aliases will stop this action.")
		}
	case "5", "fallback":
		if k.Purpose != "server" && k.Purpose != "local" {
			return errors.New("select a local or server key for the default")
		}
		enable := !k.Fallback
		for i := range db.Keys {
			db.Keys[i].Fallback = false
		}
		k.Fallback = enable
		if enable {
			if _, err := a.publicLine(*k); err != nil {
				return err
			}
			fmt.Println("  This key can be offered to any unmatched SSH host. Other identities can also apply.")
			fmt.Println("  sskeys excludes GitHub and literal Host aliases in this config. Review includes separately.")
		}
	default:
		return errors.New("choose a listed action")
	}
	yes, err := a.confirm("Save these settings on this device?")
	if err != nil || !yes {
		return err
	}
	if err := a.commit(db); err != nil {
		return err
	}
	fmt.Println("  Identity settings saved.")
	return nil
}

package main

import (
	"errors"
	"strings"

	"github.com/50UM3N/sskeys/internal/box"
)

const (
	maxDestinations = box.MaxDestinations
	syncLocal       = "local"
	syncAsk         = "ask"
	syncBox         = "box"
)

// A destination owns connection settings only. All aliases on a record
// share a fingerprint, key files and a local synchronization policy.
type destination struct {
	Alias   string `json:"alias"`
	Purpose string `json:"purpose"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	Port    int    `json:"port,omitempty"`
	Jump    string `json:"proxyJump,omitempty"`
	Repo    string `json:"repository,omitempty"`
	Write   bool   `json:"writeAccessRequested,omitempty"`
}

func (k record) destination() destination {
	return destination{k.Alias, k.Purpose, k.Host, k.User, k.Port, k.Jump, k.Repo, k.Write}
}

func (k *record) setPrimary(d destination) {
	k.Alias, k.Purpose, k.Host, k.User, k.Port = d.Alias, d.Purpose, d.Host, d.User, d.Port
	k.Jump, k.Repo, k.Write = d.Jump, d.Repo, d.Write
}

func (k record) hasAlias(alias string) bool {
	if strings.EqualFold(k.Alias, alias) {
		return true
	}
	for _, d := range k.Destinations {
		if strings.EqualFold(d.Alias, alias) {
			return true
		}
	}
	return false
}

// Project one alias for SSH operations without including sibling targets in
// its verification digest, public export or command.
func (k record) project(d destination) record {
	k.Default = k.Default && d.Alias == k.Alias || strings.EqualFold(d.Alias, k.DefaultAlias)
	k.setPrimary(d)
	k.Destinations = nil
	k.DefaultAlias = ""
	return k
}

func (k record) at(alias string) record {
	if strings.EqualFold(k.Alias, alias) {
		return k.project(k.destination())
	}
	for _, d := range k.Destinations {
		if strings.EqualFold(d.Alias, alias) {
			return k.project(d)
		}
	}
	return record{}
}

func (k record) targets() []record {
	out := make([]record, 0, len(k.Destinations)+1)
	out = append(out, k.project(k.destination()))
	for _, d := range k.Destinations {
		out = append(out, k.project(d))
	}
	return out
}

func (db inventory) allTargets() []record {
	out := make([]record, 0, len(db.Keys))
	for _, k := range db.Keys {
		out = append(out, k.targets()...)
	}
	return out
}

func (db inventory) lookup(alias string) (record, bool) {
	if i := db.find(alias); i >= 0 {
		return db.Keys[i].at(alias), true
	}
	return record{}, false
}

func (k *record) updateTarget(target record) error {
	if k.Alias == target.Alias {
		k.setPrimary(target.destination())
		k.Default = target.Default
		return nil
	}
	for i, d := range k.Destinations {
		if d.Alias == target.Alias {
			k.Destinations[i] = target.destination()
			if !target.Default && k.DefaultAlias == d.Alias {
				k.DefaultAlias = ""
			}
			return nil
		}
	}
	return errors.New("destination no longer exists")
}

func (k record) policyLabel() string {
	switch k.Sync {
	case syncLocal:
		return "Local only"
	case syncBox:
		return "Sync with Box"
	default:
		return "Ask before sync"
	}
}

package box

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/50UM3N/sskeys/internal/backup"
	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// Key is a public inventory row. Version advances with public or private
// changes. VaultID identifies only the current account's encrypted copy.
type Key struct {
	ID                   string        `json:"id"`
	Version              int           `json:"version"`
	PublicKey            string        `json:"publicKey"`
	Fingerprint          string        `json:"fingerprint"`
	Alias                string        `json:"alias"`
	Purpose              string        `json:"purpose"`
	Host                 string        `json:"host"`
	User                 string        `json:"user"`
	Port                 int           `json:"port"`
	ProxyJump            string        `json:"proxyJump"`
	Repository           string        `json:"repository"`
	WriteAccessRequested bool          `json:"writeAccessRequested"`
	Status               string        `json:"status"`
	HasVault             bool          `json:"hasVault"`
	VaultID              string        `json:"vaultId"`
	Destinations         []Destination `json:"destinations"`
}

// Destination carries public settings for another alias of the same key.
// Write is present even for read-only repositories and absent otherwise.
type Destination struct {
	Alias      string `json:"alias"`
	Purpose    string `json:"purpose"`
	Host       string `json:"host,omitempty"`
	User       string `json:"user,omitempty"`
	Port       int    `json:"port,omitempty"`
	ProxyJump  string `json:"proxyJump,omitempty"`
	Repository string `json:"repository,omitempty"`
	Write      *bool  `json:"writeAccessRequested,omitempty"`
}

const MaxDestinations = 64

var repository = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$")

// UnmarshalJSON distinguishes a negative answer from a missing capability.
// An incomplete response must never imply that an existing vault is empty.
func (k *Key) UnmarshalJSON(data []byte) error {
	type fields Key
	row := struct {
		*fields
		HasVault *bool `json:"hasVault"`
		Write    *bool `json:"writeAccessRequested"`
	}{fields: (*fields)(k)}
	if err := json.Unmarshal(data, &row); err != nil || row.HasVault == nil || k.Destinations == nil || k.Purpose == "github" && row.Write == nil {
		return errResponse
	}
	k.HasVault = *row.HasVault
	k.WriteAccessRequested = row.Write != nil && *row.Write
	return nil
}

// validTarget checks display data before a remote row reaches the terminal
// or the managed SSH config. The public identity must match its fingerprint.
func (k Key) validTarget() bool {
	if !k.validFields() || k.Version < 0 || k.Version > 2147483647 || len(k.Destinations) > MaxDestinations || k.Purpose == "local" && len(k.Destinations) > 0 {
		return false
	}
	if _, err := identity(k.PublicKey, k.Fingerprint); err != nil {
		return false
	}
	names := map[string]bool{strings.ToLower(k.Alias): true}
	for _, d := range k.Destinations {
		name := strings.ToLower(d.Alias)
		item := Key{Alias: d.Alias, Purpose: d.Purpose, Host: d.Host, User: d.User, Port: d.Port, ProxyJump: d.ProxyJump, Repository: d.Repository, WriteAccessRequested: d.Write != nil && *d.Write}
		if names[name] || d.Purpose == "local" || (d.Purpose == "github") != (d.Write != nil) || !item.validFields() {
			return false
		}
		names[name] = true
	}
	return true
}

func (k Key) validFields() bool {
	if sshconfig.CheckAlias(k.Alias) != nil {
		return false
	}
	switch k.Purpose {
	case "local", "github-account":
		return k.Host == "" && k.Port == 0 && k.ProxyJump == "" && k.Repository == "" && !k.WriteAccessRequested &&
			(k.Purpose == "local" && k.User == "" || k.Purpose == "github-account" && sshconfig.GitHubUser(k.User))
	case "server":
		return k.Repository == "" && !k.WriteAccessRequested && sshconfig.CheckHostName(k.Host) == nil &&
			sshconfig.CheckUser(k.User) == nil && sshconfig.CheckPort(k.Port) == nil &&
			sshconfig.CheckJump(k.Alias, k.ProxyJump) == nil
	case "github":
		return k.Host == "" && k.User == "" && k.Port == 0 && k.ProxyJump == "" &&
			repository.MatchString(k.Repository) && !strings.Contains(k.Repository, "-/") &&
			!strings.HasSuffix(k.Repository, "/.") && !strings.HasSuffix(k.Repository, "/..") &&
			!strings.HasSuffix(k.Repository, ".git")
	}
	return false
}

// List rejects ambiguous IDs and fingerprints before a sync can use them.
// Different identities can legitimately share an alias on separate hosts.
func (c *Client) List(ctx context.Context) ([]Key, error) {
	var result struct {
		Keys []Key `json:"keys"`
	}
	if err := c.request(ctx, "list", "", nil, &result); err != nil {
		return nil, err
	}
	if result.Keys == nil {
		return nil, errResponse
	}
	seen := make(map[string]bool, 2*len(result.Keys))
	for _, k := range result.Keys {
		if !uuid.MatchString(k.ID) || k.Version == 0 || !k.validTarget() ||
			k.Status != "pending" && k.Status != "installed" && k.Status != "archived" ||
			k.HasVault != (k.VaultID != "") || k.HasVault && !uuid.MatchString(k.VaultID) ||
			seen[k.ID] || seen[k.Fingerprint] {
			return nil, errResponse
		}
		seen[k.ID], seen[k.Fingerprint] = true, true
	}
	return result.Keys, nil
}

// Save transmits only the shared public fields, the version the operator
// reviewed and an optional signed envelope. No secret means a metadata edit.
func (c *Client) Save(ctx context.Context, k Key, secret *Secret) (id string, version int, vaultID string, err error) {
	if k.Purpose == "github" && k.Host == "github.com" && k.User == "git" && k.Port == 22 {
		k.Host, k.User, k.Port = "", "", 0
	}
	if k.Destinations == nil {
		k.Destinations = []Destination{}
	}
	if !k.validTarget() || k.Status != "" && k.Status != "pending" && k.Status != "installed" && k.Status != "archived" {
		return "", 0, "", errResponse
	}
	body := struct {
		backup.Entry
		Destinations []Destination `json:"destinations"`
		Version      int           `json:"version"`
		Archived     bool          `json:"archived"`
		Secret       *Secret       `json:"secret,omitempty"`
	}{
		Entry: backup.Entry{
			PublicKey: k.PublicKey, Alias: k.Alias, Purpose: k.Purpose, Host: k.Host, User: k.User,
			Port: k.Port, ProxyJump: k.ProxyJump, Repository: k.Repository,
		},
		Destinations: k.Destinations, Version: k.Version, Archived: k.Status == "archived", Secret: secret,
	}
	if k.Purpose == "github" {
		body.Write = &k.WriteAccessRequested
	}
	var result struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
		VaultID string `json:"vaultId"`
	}
	if err := c.request(ctx, "save", "", body, &result); err != nil {
		return "", 0, "", err
	}
	if !uuid.MatchString(result.ID) || k.ID != "" && result.ID != k.ID ||
		result.Version > 2147483647 || result.Version != k.Version+1 ||
		secret != nil && (!uuid.MatchString(result.VaultID) || result.VaultID == k.VaultID) ||
		secret == nil && result.VaultID != k.VaultID {
		return "", 0, "", errResponse
	}
	return result.ID, result.Version, result.VaultID, nil
}

// Read fetches one encrypted copy. Refuse to pair it with metadata that
// changed between the operator's preview and the download.
func (c *Client) Read(ctx context.Context, id string, version int) (Secret, error) {
	var result struct {
		Version int    `json:"version"`
		Secret  Secret `json:"secret"`
	}
	if err := c.request(ctx, "read", id, nil, &result); err != nil {
		return Secret{}, err
	}
	if version < 1 || version != result.Version {
		return Secret{}, ErrConflict
	}
	return result.Secret, nil
}

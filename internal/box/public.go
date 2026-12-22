package box

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// PublicKey contains only the fields needed to review and install an active
// identity. A public-only token cannot read the inventory or a vault entry.
type PublicKey struct {
	ID          string `json:"id"`
	Version     int    `json:"version"`
	Name        string `json:"name"`
	PublicKey   string `json:"publicKey"`
	Fingerprint string `json:"fingerprint"`
}

func (k PublicKey) valid() bool {
	if !uuid.MatchString(k.ID) || k.Version <= 0 || k.Version > 2147483647 ||
		strings.TrimSpace(k.Name) == "" || utf8.RuneCountInString(k.Name) > 128 ||
		strings.IndexFunc(k.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || len(k.PublicKey) > 2048 {
		return false
	}
	_, err := identity(k.PublicKey, k.Fingerprint)
	return err == nil
}

// PublicKeys bounds and validates the picker before displaying remote data.
func (c *Client) PublicKeys(ctx context.Context) ([]PublicKey, error) {
	var result struct {
		Keys []PublicKey `json:"keys"`
	}
	if err := c.request(ctx, "publicKeys", "", nil, &result); err != nil {
		return nil, err
	}
	if result.Keys == nil {
		return nil, errResponse
	}
	seen := make(map[string]bool, 2*len(result.Keys))
	for _, k := range result.Keys {
		if !k.valid() || seen[k.ID] || seen[k.Fingerprint] {
			return nil, errResponse
		}
		seen[k.ID], seen[k.Fingerprint] = true, true
	}
	return result.Keys, nil
}

// RegisterServer adds one unverified login to the selected fingerprint and
// revision. It never submits an installation or verification claim.
func (c *Client) RegisterServer(ctx context.Context, k PublicKey, alias, host, user string, port int) error {
	if !k.valid() || sshconfig.CheckAlias(alias) != nil || sshconfig.CheckHostName(host) != nil ||
		sshconfig.CheckUser(user) != nil || sshconfig.CheckPort(port) != nil {
		return errResponse
	}
	body := map[string]any{"version": k.Version, "fingerprint": k.Fingerprint, "alias": alias, "host": host, "user": user, "port": port}
	var result struct {
		OK bool `json:"ok"`
	}
	if err := c.request(ctx, "authorize", k.ID, body, &result); err != nil {
		return err
	}
	if !result.OK {
		return errResponse
	}
	return nil
}

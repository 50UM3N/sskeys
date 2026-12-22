package box

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var (
	codePattern = regexp.MustCompile("^[A-F0-9]{8}$")
	invalidName = regexp.MustCompile("[^A-Za-z0-9._-]")
)

// Approval exposes only verified status fields. The caller stores a rotated
// app token on successful replacement and clears its bytes after use.
type Approval struct {
	Status, RequestID, Code string
	ExpiresAt               time.Time
	ReplacementToken        []byte
}

type pendingRequest struct {
	id, code string
	replace  bool
}

type exchangeRequest struct {
	Token     string `json:"token"`
	Nonce     string `json:"nonce"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
	Name      string `json:"name"`
	Platform  string `json:"platform"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
	Action    string `json:"action"`
	RequestID string `json:"requestId,omitempty"`
}

type sessionInfo struct {
	TokenID        string    `json:"tokenId"`
	Scope          string    `json:"scope"`
	ExpiresAt      time.Time `json:"expiresAt"`
	TokenExpiresAt time.Time `json:"tokenExpiresAt"`
}

type exchangeReply struct {
	sessionInfo
	Status           string   `json:"status"`
	RequestID        string   `json:"requestId"`
	Code             string   `json:"code"`
	Token            string   `json:"token"`
	ReplacementToken string   `json:"replacementToken"`
	UserID           string   `json:"userId"`
	Login            string   `json:"login"`
	Wrap             *wrapped `json:"wrap"`
}

// DeviceName is the display label the operator compares with the dashboard.
// Device authentication always uses the signing key.
func DeviceName() string {
	name, _ := os.Hostname()
	if name == "" {
		return runtime.GOOS
	}
	name = invalidName.ReplaceAllString(name, "-")
	return name[:min(len(name), 63)]
}

func validRandom(raw []byte) bool {
	if len(raw) != 43 {
		return false
	}
	var decoded [32]byte
	defer clear(decoded[:])
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], raw)
	return err == nil && n == len(decoded)
}

// ValidToken checks the prefix and canonical unpadded 32-byte encoding.
func ValidToken(token []byte) bool {
	return bytes.HasPrefix(token, []byte("ssk_")) && validRandom(token[4:])
}

// Exchange signs a fresh, one-use challenge for exactly one operation.
// A device mismatch never starts a replacement without a separate request.
func (c *Client) Exchange(ctx context.Context, token []byte, key ed25519.PrivateKey, action, requestID string) (Approval, error) {
	if c.token != "" {
		return Approval{}, errors.New("disconnect before signing in again")
	}
	if !ValidToken(token) {
		return Approval{}, errors.New("invalid Box app token format")
	}
	if len(key) != ed25519.PrivateKeySize {
		return Approval{}, errors.New("invalid sskeys device key")
	}
	device := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(device)
	if !device.Equal(key) {
		return Approval{}, errors.New("invalid sskeys device key")
	}
	switch action {
	case "connect", "replace":
		if requestID != "" {
			return Approval{}, errors.New("unexpected Box approval request ID")
		}
	case "poll", "cancel":
		if !uuid.MatchString(requestID) || requestID != c.pending.id {
			return Approval{}, errors.New("invalid Box approval request ID")
		}
	default:
		return Approval{}, errors.New("invalid Box approval action")
	}
	var challenge struct {
		Nonce string `json:"nonce"`
	}
	if err := c.request(ctx, "challenge", "", struct{}{}, &challenge); err != nil {
		return Approval{}, err
	}
	if !validRandom([]byte(challenge.Nonce)) {
		return Approval{}, errResponse
	}
	encode := base64.RawURLEncoding.EncodeToString
	body := exchangeRequest{
		Token: string(token), Nonce: challenge.Nonce, PublicKey: encode(device.Public().(ed25519.PublicKey)),
		Name: DeviceName(), Platform: runtime.GOOS, Arch: runtime.GOARCH,
		Version: c.version, Action: action, RequestID: requestID,
	}
	if requestID == "" {
		requestID = "-"
	}
	message := []byte(strings.Join([]string{"sskeys-v2.1", body.Nonce, body.Token, body.PublicKey,
		body.Name, body.Platform, body.Arch, body.Version, body.Action, requestID}, "\n"))
	body.Signature = encode(ed25519.Sign(device, message))
	clear(message)
	var reply exchangeReply
	if err := c.request(ctx, "exchange", "", body, &reply); err != nil {
		return Approval{}, err
	}
	return c.approval(body, reply)
}

func (c *Client) approval(req exchangeRequest, reply exchangeReply) (Approval, error) {
	result := Approval{Status: reply.Status}
	switch reply.Status {
	case "pending":
		if req.Action == "cancel" || !uuid.MatchString(reply.RequestID) ||
			req.RequestID != "" && (reply.RequestID != req.RequestID || reply.Code != c.pending.code) ||
			!codePattern.MatchString(reply.Code) || !reply.ExpiresAt.After(time.Now()) {
			return Approval{}, errResponse
		}
		if req.RequestID == "" {
			c.pending = pendingRequest{id: reply.RequestID, code: reply.Code, replace: req.Action == "replace"}
		}
		result.RequestID, result.Code, result.ExpiresAt = reply.RequestID, reply.Code, reply.ExpiresAt
		return result, nil
	case "mismatch", "denied", "expired", "cancelled":
	case "ready":
		if !validRandom([]byte(reply.Token)) {
			return Approval{}, errResponse
		}
		c.token = reply.Token
		if err := c.startSession(req, reply); err != nil {
			c.Close()
			return Approval{}, err
		}
		result.ExpiresAt = reply.ExpiresAt
		if reply.ReplacementToken != "" {
			result.ReplacementToken = []byte(reply.ReplacementToken)
		}
	default:
		return Approval{}, errResponse
	}
	c.pending = pendingRequest{}
	return result, nil
}

// startSession validates the account, scope, time limits and app-token
// wrapper together before publishing session data to the CLI.
func (c *Client) startSession(req exchangeRequest, reply exchangeReply) error {
	if req.Action != "connect" && req.Action != "poll" ||
		!uuid.MatchString(reply.UserID) || !loginPattern.MatchString(reply.Login) ||
		!uuid.MatchString(reply.TokenID) || !reply.ExpiresAt.After(time.Now()) ||
		!reply.TokenExpiresAt.IsZero() && reply.ExpiresAt.After(reply.TokenExpiresAt) {
		return errResponse
	}
	token := req.Token
	if (req.Action == "poll" && c.pending.replace) != (reply.ReplacementToken != "") {
		return errResponse
	}
	if reply.ReplacementToken != "" {
		if !ValidToken([]byte(reply.ReplacementToken)) || reply.ReplacementToken == token {
			return errResponse
		}
		token = reply.ReplacementToken
	}
	switch reply.Scope {
	case "metadata", "public":
		if reply.Wrap != nil {
			return errResponse
		}
	case "backup", "restore", "full":
		if reply.Wrap == nil {
			return errResponse
		}
		key, err := reply.Wrap.unlock(token, reply.UserID)
		if err != nil {
			return err
		}
		c.vault = key
	default:
		return errResponse
	}
	c.UserID, c.LoginName = reply.UserID, reply.Login
	c.TokenID, c.Scope = reply.TokenID, reply.Scope
	c.TokenExpiresAt, c.ExpiresAt = reply.TokenExpiresAt, reply.ExpiresAt
	return nil
}

// Session checks that the same live grant is still in effect. It never
// refreshes, exchanges a stored app token or repeats a failed write.
func (c *Client) Session(ctx context.Context) error {
	if err := c.CheckCompatibility(ctx); err != nil {
		return err
	}
	var info sessionInfo
	err := c.request(ctx, "session", "", nil, &info)
	if err != nil && !errors.Is(err, errResponse) {
		return err
	}
	if err != nil || info.TokenID != c.TokenID || info.Scope != c.Scope || !info.ExpiresAt.Equal(c.ExpiresAt) ||
		!info.TokenExpiresAt.Equal(c.TokenExpiresAt) {
		c.Close()
		return fmt.Errorf("%w: %w", ErrUnauthorized, errResponse)
	}
	return c.authorize("session")
}

// authorize also guards the local use of a cached vault key after expiry.
func (c *Client) authorize(operation string) error {
	if c.token == "" || !c.ExpiresAt.After(time.Now()) {
		c.forget()
		return ErrUnauthorized
	}
	switch operation {
	case "session":
		return nil
	case "publicKeys", "authorize":
		if c.Scope == "public" || c.Scope == "full" {
			return nil
		}
	case "list":
		if c.Scope == "metadata" || c.Scope == "full" || c.Scope == "backup" || c.Scope == "restore" {
			return nil
		}
	case "read":
		if c.Scope == "restore" || c.Scope == "full" {
			return nil
		}
	case "save", "report":
		if c.Scope == "backup" || c.Scope == "full" {
			return nil
		}
	}
	return ErrScope
}

// Package box implements the authenticated sskeys v2 protocol. A Client
// belongs to one interactive session on one verified HTTPS origin.
package box

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/50UM3N/sskeys/internal/private"
)

var (
	ErrCertificate  = errors.New("Box certificate verification failed, check the IP address, clock and trusted Box CA")
	ErrUnauthorized = errors.New("Box session expired or revoked, sign in again")
	ErrConflict     = errors.New("the Box record changed, refresh and review the differences")
	errResponse     = errors.New("invalid response from Box")
	uuid            = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$")
	loginPattern    = regexp.MustCompile("^[a-z][a-z0-9_-]{1,31}$")
)

// The catalog may offer new operations. Only these exact method and path
// pairs can receive credentials or encrypted records from this client.
var supported = map[string]string{
	"login":  "POST /api/sskeys/login",
	"logout": "POST /api/sskeys/logout",
	"list":   "GET /api/sskeys/keys",
	"save":   "PUT /api/sskeys/keys",
	"read":   "GET /api/sskeys/keys/{id}",
}

// Client keeps credentials in memory. The CLI calls its methods serially
// and closes it before switching accounts, servers or network connections.
type Client struct {
	UserID, LoginName string
	origin            string
	http              *http.Client
	operations        map[string]string
	token             string
	vault             []byte
}

// Connect discovers the v2 catalog before login. An explicit CA file
// restricts trust to its certificates for this connection alone.
func Connect(ctx context.Context, ip string, port int, caPath string) (*Client, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return nil, errors.New("enter a Box IP address without a protocol, port or path")
	}
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("enter a Box port from 1 to 65535")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		pem, err := private.Read(caPath)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot read the CA file", ErrCertificate)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: expected a PEM certificate", ErrCertificate)
		}
	}
	c := &Client{
		origin: "https://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)),
		http: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:        config,
				TLSHandshakeTimeout:    5 * time.Second,
				IdleConnTimeout:        30 * time.Second,
				MaxResponseHeaderBytes: 32 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	var catalog struct {
		Version    int               `json:"version"`
		Operations map[string]string `json:"operations"`
	}
	if err := c.request(ctx, "catalog", "", nil, &catalog); err != nil {
		c.Close()
		return nil, err
	}
	for name, expected := range supported {
		if catalog.Version != 2 || catalog.Operations[name] != expected {
			c.Close()
			return nil, errors.New("this server does not offer a compatible sskeys v2 catalog")
		}
	}
	c.operations = catalog.Operations
	return c, nil
}

// Login authenticates the account and unlocks its vault key. A valid
// sign-in with an unusable password wrapper is immediately revoked.
func (c *Client) Login(ctx context.Context, login string, password []byte) error {
	if c.token != "" {
		return errors.New("disconnect before signing in again")
	}
	if !loginPattern.MatchString(login) || !utf8.Valid(password) || len(password) == 0 || utf8.RuneCount(password) > 256 {
		return errors.New("invalid Box login or password")
	}
	var response struct {
		Token  string  `json:"token"`
		UserID string  `json:"userId"`
		Login  string  `json:"login"`
		Wrap   wrapped `json:"wrap"`
	}
	body := map[string]string{"login": login, "password": string(password)}
	if err := c.request(ctx, "login", "", body, &response); err != nil {
		return err
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(response.Token)
	defer clear(token)
	if err != nil || len(response.Token) != 43 || len(token) != 32 {
		return errResponse
	}
	c.token = response.Token
	if !uuid.MatchString(response.UserID) || response.Login != login {
		c.Close()
		return errResponse
	}
	key, err := response.Wrap.unlock(password, response.UserID)
	if err != nil {
		c.Close()
		return err
	}
	c.vault, c.UserID, c.LoginName = key, response.UserID, response.Login
	return nil
}

func (c *Client) forget() {
	clear(c.vault)
	c.vault = nil
	c.token, c.UserID, c.LoginName = "", "", ""
}

// Close makes a bounded logout attempt even when the original command
// context was cancelled, then releases credentials and idle sockets.
func (c *Client) Close() {
	if c.token != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.request(ctx, "logout", "", struct{}{}, nil)
	}
	c.forget()
	c.http.CloseIdleConnections()
}

// request builds URLs only from validated catalog entries. Never print
// response bodies, remote error strings, tokens or credential-bearing fields.
func (c *Client) request(ctx context.Context, name, id string, body, result any) error {
	operation := c.operations[name]
	if name == "catalog" {
		operation = "GET /api/sskeys/catalog"
	} else if name != "login" && c.token == "" {
		return ErrUnauthorized
	}
	method, path, ok := strings.Cut(operation, " ")
	if !ok || name == "read" && !uuid.MatchString(id) {
		return errResponse
	}
	var input io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return errors.New("failed to encode the Box request")
		}
		input = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+strings.Replace(path, "{id}", id, 1), input)
	if err != nil {
		return errors.New("invalid Box endpoint")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.As(err, &cert):
			return ErrCertificate
		default:
			return errors.New("cannot reach Box over HTTPS, check the network, VPN and server address")
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.responseError(name, resp.StatusCode)
	}
	if result == nil {
		return nil
	}
	limit := int64(16 << 10)
	switch name {
	case "list":
		limit = 8 << 20
	case "read":
		limit = 96 << 10
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(data)
	if err != nil || int64(len(data)) > limit || !utf8.Valid(data) || json.Unmarshal(data, result) != nil {
		return errResponse
	}
	return nil
}

// responseError reports only local descriptions. An expired bearer session
// also revokes the in-memory ability to open or seal additional records.
func (c *Client) responseError(name string, code int) error {
	switch code {
	case http.StatusUnauthorized:
		if name == "login" {
			return errors.New("Box rejected the login or password")
		}
		c.forget()
		return ErrUnauthorized
	case http.StatusConflict:
		if name == "login" {
			return errors.New("cannot open the SSH vault, keep your local copies and check for a Box password reset")
		}
		return ErrConflict
	case http.StatusTooManyRequests, http.StatusLocked:
		return errors.New("Box temporarily limited access, wait before trying again")
	case http.StatusForbidden:
		return errors.New("this account or device does not have permission for that Box operation")
	case http.StatusNotFound:
		if name == "catalog" {
			return errors.New("this server does not offer the sskeys catalog")
		}
		return errors.New("Box record unavailable, refresh the list")
	default:
		return fmt.Errorf("Box %s failed (HTTP %d)", name, code)
	}
}

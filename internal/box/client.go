// Package box implements the authenticated sskeys v2 protocol. A Client
// belongs to one interactive session on one verified HTTPS origin.
package box

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	ErrUpgrade      = errors.New("incompatible sskeys catalog, upgrade Box for app token and device approval support")
	ErrUnauthorized = errors.New("Box token or session rejected, expired or revoked, reconnect from the Box menu")
	ErrScope        = errors.New("the Box app token does not permit this operation")
	ErrConflict     = errors.New("the Box record changed, refresh and review the differences")
	errResponse     = errors.New("invalid response from Box")
	uuid            = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$")
	loginPattern    = regexp.MustCompile("^[a-z][a-z0-9_-]{1,31}$")
)

// The catalog may offer new operations. Only these exact method and path
// pairs can receive credentials or encrypted records from this client.
var supported = map[string]string{
	"challenge": "POST /api/sskeys/challenge",
	"exchange":  "POST /api/sskeys/exchange",
	"session":   "GET /api/sskeys/session",
	"logout":    "POST /api/sskeys/logout",
	"list":      "GET /api/sskeys/keys",
	"save":      "PUT /api/sskeys/keys",
	"read":      "GET /api/sskeys/keys/{id}",
}

// Client keeps credentials in memory. The CLI calls its methods serially
// and closes it before switching accounts, servers or network connections.
type Client struct {
	Reporting                 bool
	UserID, LoginName         string
	Scope, TokenID            string
	ExpiresAt, TokenExpiresAt time.Time
	// CAHash binds cached credentials to the exact CA bytes used for this
	// TLS connection. It is empty when using the system trust store.
	CAHash  string
	origin  string
	http    *http.Client
	token   string
	vault   []byte
	pending pendingRequest
}

// Both clients connect directly, refuse redirects and have bounded lifetimes.
// A nil root pool uses the system trust store.
func newHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:    5 * time.Second,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Connect uses system trust unless the operator previously selected a CA.
func Connect(ctx context.Context, ip string, port int, caPath string) (*Client, error) {
	if caPath == "" {
		return discover(ctx, ip, port, nil)
	}
	raw, err := private.Read(caPath)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read the CA file", ErrCertificate)
	}
	return ConnectWithCA(ctx, ip, port, raw)
}

// ConnectWithCA verifies the server using only the supplied CA. No system
// settings change and nothing is written to disk during discovery.
func ConnectWithCA(ctx context.Context, ip string, port int, certPEM []byte) (*Client, error) {
	cert, _, err := ParseCA(certPEM)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return nil, ErrCertificate
	}
	c, err := discover(ctx, ip, port, roots)
	if err != nil {
		return nil, err
	}
	c.CAHash = fmt.Sprintf("%x", sha256.Sum256(certPEM))
	return c, nil
}

func discover(ctx context.Context, ip string, port int, roots *x509.CertPool) (*Client, error) {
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
	c := &Client{
		origin: "https://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)),
		http:   newHTTPClient(roots),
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
			return nil, ErrUpgrade
		}
	}
	c.Reporting = catalog.Operations["report"] == reportRoute
	return c, nil
}

func (c *Client) forget() {
	clear(c.vault)
	c.vault = nil
	c.token, c.UserID, c.LoginName = "", "", ""
	c.Scope, c.TokenID = "", ""
	c.ExpiresAt, c.TokenExpiresAt = time.Time{}, time.Time{}
	c.pending = pendingRequest{}
}

// Active reports whether this client still holds a bearer token. Session
// verifies the server-side grant and checks the deadline.
func (c *Client) Active() bool { return c.token != "" }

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
	operation := supported[name]
	if c.Reporting {
		if name == "report" {
			operation = reportRoute
		}
		if name == "list" {
			operation += "?extended=1"
		}
	}
	if name == "catalog" {
		operation = "GET /api/sskeys/catalog"
	} else if name != "challenge" && name != "exchange" && name != "logout" {
		if err := c.authorize(name); err != nil {
			return err
		}
	}
	method, path, ok := strings.Cut(operation, " ")
	if !ok || (name == "read" || name == "report") && !uuid.MatchString(id) {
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
		req.GetBody = nil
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
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Box response interrupted, check the network and refresh before retrying")
	}
	if int64(len(data)) > limit || !utf8.Valid(data) || json.Unmarshal(data, result) != nil {
		return errResponse
	}
	return nil
}

// responseError reports only local descriptions. An expired bearer session
// also revokes the in-memory ability to open or seal additional records.
func (c *Client) responseError(name string, code int) error {
	switch code {
	case http.StatusUnauthorized:
		if name == "catalog" || name == "challenge" {
			return errors.New("Box denied access before authentication, check the server and VPN settings")
		}
		c.forget()
		return ErrUnauthorized
	case http.StatusConflict:
		if name == "exchange" {
			return errors.New("device challenge or approval changed, check Box Security and sign in again")
		}
		return ErrConflict
	case http.StatusTooManyRequests, http.StatusLocked:
		return errors.New("Box temporarily limited access, wait before trying again")
	case http.StatusForbidden:
		return ErrScope
	case http.StatusNotFound:
		if name == "catalog" {
			return ErrUpgrade
		}
		return errors.New("Box record unavailable, refresh the list")
	default:
		return fmt.Errorf("Box %s failed (HTTP %d)", name, code)
	}
}

const reportRoute = "POST /api/sskeys/keys/{id}/verification"

// Report transmits a closed outcome code, never remote text or credentials.
func (c *Client) Report(ctx context.Context, id string, version int, fingerprint, status string, checked time.Time) error {
	if !c.Reporting {
		return ErrUpgrade
	}
	return c.request(ctx, "report", id, map[string]any{"version": version, "fingerprint": fingerprint, "status": status, "checkedAt": checked.UTC().Truncate(time.Millisecond)}, nil)
}

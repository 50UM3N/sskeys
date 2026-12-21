package box

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxCA = 64 << 10

var dnsLabel = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

// ParseCA returns one normalized certificate and the SHA-256 fingerprint of
// its DER bytes. A bundle would trust additional CAs the operator never saw.
func ParseCA(raw []byte) ([]byte, string, error) {
	if len(raw) == 0 || len(raw) > maxCA {
		return nil, "", fmt.Errorf("%w: expected a CA file up to 64 KiB", ErrCertificate)
	}
	data := bytes.TrimSpace(raw)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, "", fmt.Errorf("%w: expected one PEM CA certificate", ErrCertificate)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.BasicConstraintsValid || !cert.IsCA ||
		cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, "", fmt.Errorf("%w: expected a certificate authority", ErrCertificate)
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, "", fmt.Errorf("%w: CA certificate outside its validity period", ErrCertificate)
	}
	sum := sha256.Sum256(cert.Raw)
	return pem.EncodeToMemory(block), strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":"), nil
}

func validCAAddress(source string) bool {
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil ||
		strings.ContainsAny(source, "?#") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	if len(host) > 253 || strings.Contains(u.Host, "[") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// DownloadCA fetches a candidate over an isolated, credential-free client.
// Only the operator's independent fingerprint check establishes trust.
func DownloadCA(ctx context.Context, source string) ([]byte, string, error) {
	if !validCAAddress(source) {
		return nil, "", errors.New("enter a direct HTTP or HTTPS CA URL without credentials, query or fragment")
	}
	client := newHTTPClient(nil)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, "", errors.New("invalid CA URL")
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", errors.New("cannot download the CA, check the address and network or use a local file")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("CA download failed (HTTP %d)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCA+1))
	if err != nil {
		return nil, "", errors.New("cannot read the CA download")
	}
	return ParseCA(data)
}

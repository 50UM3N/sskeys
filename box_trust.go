package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// configureEndpoint invalidates trust and credential references on an origin
// change. No credential can follow an edited address or a new trust decision.
func (a *app) configureEndpoint(s boxSettings) (boxSettings, error) {
	heading("Box / Server")
	ip, err := a.checked("Box IP address", s.IP, checkBoxIP)
	if err != nil {
		return s, err
	}
	port := s.Port
	if port == 0 || ip != s.IP {
		port = 443
	}
	value, err := a.checked("HTTPS port", strconv.Itoa(port), func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("enter a numeric HTTPS port")
		}
		return sshconfig.CheckPort(n)
	})
	if err != nil {
		return s, err
	}
	port, _ = strconv.Atoi(value)
	if ip != s.IP || port != s.Port {
		s = boxSettings{IP: ip, Port: port}
	}
	s.Offline = false
	return s, nil
}

// verifyBox first tries the saved trust decision. Only explicit setup or a
// certificate error can request a new trust anchor. A failed check is inert.
func (a *app) verifyBox(s *boxSettings, change bool) (*box.Client, error) {
	field("Endpoint", "https://"+s.endpoint())
	if !change {
		client, err := box.Connect(a.ctx, s.IP, s.Port, s.CA, version)
		if !errors.Is(err, box.ErrCertificate) {
			return client, err
		}
		fmt.Println("  Certificate verification failed. Check the address and system clock.")
	}
	heading("Box / Certificate")
	fmt.Println("  [1] Download from URL     [2] Import a local file")
	fmt.Println("  [3] Use system trust      [0] Cancel")
	choice, err := a.ask("Certificate source", "")
	if err != nil {
		return nil, err
	}
	var pem []byte
	var fingerprint string
	switch choice {
	case "1":
		url, e := a.ask("Remote CA certificate URL", "")
		if e != nil {
			return nil, e
		}
		if url == "" {
			return nil, errCancelled
		}
		ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
		defer cancel()
		pem, fingerprint, err = box.DownloadCA(ctx, url)
	case "2":
		path, e := a.ask("CA file (.crt or .pem)", "")
		if e != nil {
			return nil, e
		}
		if path == "" {
			return nil, errCancelled
		}
		data, e := private.Read(strings.Trim(path, "\""))
		if e != nil {
			return nil, e
		}
		pem, fingerprint, err = box.ParseCA(data)
		clear(data)
	case "3":
		client, e := box.Connect(a.ctx, s.IP, s.Port, "", version)
		if e == nil {
			s.CA = ""
		}
		return client, e
	case "", "0":
		return nil, errCancelled
	default:
		return nil, errors.New("choose a listed certificate source")
	}
	if err != nil {
		return nil, err
	}
	field("SHA-256", fingerprint)
	fmt.Println("  Compare with the fingerprint on your Box or another trusted device.")
	fmt.Println("  On the server, run sudo ssctl tls fingerprint.")
	ok, err := a.confirm("Fingerprint matches and trust for sskeys only?")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errCancelled
	}
	client, err := box.ConnectWithCA(a.ctx, s.IP, s.Port, pem, version)
	if err != nil {
		return nil, err
	}
	path, err := a.saveCA(pem)
	if err != nil {
		client.Close()
		return nil, err
	}
	s.CA = path
	field("Trust", paint(good, "Verified")+"   Saved for sskeys only")
	return client, nil
}

// saveCA keeps server migrations independent of the active connection.
func (a *app) saveCA(pem []byte) (string, error) {
	lock, err := a.lock()
	if err != nil {
		return "", err
	}
	defer lock.Close()
	dir := filepath.Join(a.dir, "certificates")
	if err = private.Dir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%x.crt", sha256.Sum256(pem)))
	return path, private.Write(path, pem)
}

// deviceKey is a dedicated, per-origin signing identity. It is never a
// managed SSH key and never enters backups, account settings or migration.
func (a *app) deviceKey(s boxSettings, create bool) (ed25519.PrivateKey, error) {
	path := filepath.Join(a.dir, fmt.Sprintf("device-%x", sha256.Sum256([]byte(s.endpoint()))))
	if create {
		lock, err := a.lock()
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}
	seed, err := private.Read(path)
	if create && os.IsNotExist(err) {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		err = private.Create(path, seed)
	}
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("device identity unavailable, use a new token or recover registration")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

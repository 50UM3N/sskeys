package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// The saved server is an invitation to reconnect. Credentials, login tokens,
// private files and decrypted vault data never enter this document.
type boxSettings struct {
	IP       string              `json:"ip,omitempty"`
	Port     int                 `json:"port,omitempty"`
	CA       string              `json:"ca,omitempty"`
	Login    string              `json:"login,omitempty"`
	UserID   string              `json:"userId,omitempty"`
	Offline  bool                `json:"offline,omitempty"`
	LastSync time.Time           `json:"lastSync,omitempty"`
	Marks    map[string]syncMark `json:"marks,omitempty"`
}

type syncMark struct {
	ID       string `json:"id"`
	VaultID  string `json:"vaultId"`
	Metadata string `json:"metadata"`
	File     string `json:"file"`
}

var boxLogin = regexp.MustCompile("^[a-z][a-z0-9_-]{1,31}$")

func (s boxSettings) endpoint() string {
	return net.JoinHostPort(s.IP, strconv.Itoa(s.Port))
}

func (s boxSettings) sameAccount(other boxSettings) bool {
	return s.UserID != "" && s.UserID == other.UserID && s.IP == other.IP && s.Port == other.Port && s.CA == other.CA
}

func checkBoxIP(text string) error {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("enter the Box IPv4 or IPv6 address without a scheme or port")
	}
	return nil
}

func (a *app) boxSettings() (boxSettings, error) {
	var s boxSettings
	raw, err := private.Read(filepath.Join(a.dir, "box.json"))
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if json.Unmarshal(raw, &s) != nil || (s.IP == "" && !s.Offline) || (s.IP != "" &&
		(checkBoxIP(s.IP) != nil || sshconfig.CheckPort(s.Port) != nil || !boxLogin.MatchString(s.Login) || s.UserID == "" ||
			s.CA != "" && !filepath.IsAbs(s.CA))) {
		return boxSettings{}, errors.New("invalid Box preferences, choose Configure to enter the server again")
	}
	return s, nil
}

// writeBox runs under the same local lock as inventory updates.
func (a *app) writeBox(s boxSettings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return private.Write(filepath.Join(a.dir, "box.json"), append(data, '\n'))
}

func (a *app) selectBox(s boxSettings, client *box.Client) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if previous, err := a.boxSettings(); err == nil && previous.sameAccount(s) {
		s.Marks, s.LastSync = previous.Marks, previous.LastSync
	}
	if err := a.writeBox(s); err != nil {
		return err
	}
	a.signOut()
	a.server, a.client = s, client
	return nil
}

func (a *app) signOut() {
	if a.client != nil {
		a.client.Close()
		a.client = nil
	}
}

func (a *app) printBox() {
	s, err := a.boxSettings()
	switch {
	case a.client != nil:
		field("Box", paint(good, "Signed in")+"   "+a.server.Login+" @ "+a.server.endpoint())
	case err != nil:
		field("Box", "Check preferences   O  Configure")
	case s.Offline:
		field("Box", "Offline only")
	case s.IP == "":
		field("Box", "Local only   O  Connect to Box")
	default:
		field("Box", "Signed out   "+s.Login+" @ "+s.endpoint())
	}
	if !s.LastSync.IsZero() {
		field("Last sync", s.LastSync.Local().Format("02 Jan 2006 15:04"))
	}
}

// loginBox checks the TLS server and catalog before requesting credentials.
// A replacement server always starts with a fresh trust decision.
func (a *app) loginBox(s boxSettings, configure bool) (*box.Client, boxSettings, error) {
	heading("Connect to Box")
	if configure || s.IP == "" {
		ip, err := a.checked("Box IP address", s.IP, checkBoxIP)
		if err != nil {
			return nil, s, err
		}
		if ip != s.IP {
			s.CA = ""
		}
		s.IP = ip
		if s.Port == 0 {
			s.Port = 443
		}
		_, err = a.checked("HTTPS port", strconv.Itoa(s.Port), func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil {
				return errors.New("enter a numeric HTTPS port")
			}
			if err := sshconfig.CheckPort(n); err != nil {
				return err
			}
			if s.Port != n {
				s.CA = ""
			}
			s.Port = n
			return nil
		})
		if err != nil {
			return nil, s, err
		}
	}
	field("Endpoint", "https://"+s.endpoint())
	client, err := box.Connect(a.ctx, s.IP, s.Port, s.CA)
	if errors.Is(err, box.ErrCertificate) {
		fmt.Println("  Box certificate is untrusted. Check the CA fingerprint with your administrator.")
		path, e := a.ask("Trusted Box CA file (.crt or .pem, Enter to cancel)", "")
		if e != nil {
			return nil, s, e
		}
		if path == "" {
			return nil, s, errCancelled
		}
		s.CA, e = filepath.Abs(path)
		if e != nil {
			return nil, s, e
		}
		client, err = box.Connect(a.ctx, s.IP, s.Port, s.CA)
	}
	if err != nil {
		return nil, s, err
	}
	field("Catalog", paint(good, "Verified")+"   sskeys v2")
	login, err := a.checked("Box login", s.Login, func(value string) error {
		if !boxLogin.MatchString(value) {
			return errors.New("enter your Box login")
		}
		return nil
	})
	if err != nil {
		client.Close()
		return nil, s, err
	}
	password, err := a.secret("Box password (hidden)", false)
	if err != nil {
		client.Close()
		return nil, s, err
	}
	defer clear(password)
	if err = client.Login(a.ctx, login, password); err != nil {
		client.Close()
		return nil, s, err
	}
	return client, boxSettings{IP: s.IP, Port: s.Port, CA: s.CA, Login: client.LoginName, UserID: client.UserID}, nil
}

// connectBox changes the saved server only after successful authentication.
func (a *app) connectBox(configure bool) error {
	if a.client != nil && !configure {
		return nil
	}
	s, err := a.boxSettings()
	if err != nil && !configure {
		return err
	}
	if s.Offline && !configure {
		yes, e := a.confirm("Leave offline mode and connect to Box?")
		if e != nil {
			return e
		}
		if !yes {
			return errCancelled
		}
	}
	client, s, err := a.loginBox(s, configure)
	if err != nil {
		return err
	}
	if err := a.selectBox(s, client); err != nil {
		client.Close()
		return err
	}
	fmt.Println(paint(good, "  Signed in. No keys have been transferred."))
	return nil
}

func (a *app) boxAction(action string) error {
	if a.localOnly {
		return errors.New("Box is disabled for this --local session")
	}
	if action == "" {
		return a.boxMenu()
	}
	if action == "offline" {
		s, err := a.boxSettings()
		if err != nil {
			return err
		}
		s.Offline = true
		if err := a.selectBox(s, nil); err != nil {
			return err
		}
		fmt.Println("  Offline only. Changes stay local until you reconnect.")
		return nil
	}
	if action == "connect" {
		return a.connectBox(true)
	}
	if action != "backup" && action != "restore" && action != "sync" && action != "migrate" {
		return errors.New("use box connect, backup, restore, sync, migrate or offline")
	}
	if err := a.connectBox(false); err != nil {
		return err
	}
	var err error
	if action == "migrate" {
		err = a.migrateBox()
	} else {
		err = a.transfer(action, "", nil)
	}
	if errors.Is(err, box.ErrUnauthorized) {
		a.signOut()
	}
	return err
}

func (a *app) boxMenu() error {
	choices := map[string]string{"c": "connect", "b": "backup", "r": "restore", "s": "sync", "m": "migrate", "f": "offline"}
	for {
		heading("Box   /   server and sync")
		a.printBox()
		fmt.Println("\n  C  Configure or sign in       S  Compare and sync")
		fmt.Println("  B  Back up all keys          R  Restore from Box")
		fmt.Println("  M  Copy to replacement Box   F  Offline only")
		choice, err := a.ask("Action (Enter to return)", "")
		if err != nil {
			return err
		}
		if choice == "" || strings.EqualFold(choice, "q") {
			return nil
		}
		action, ok := choices[strings.ToLower(choice)]
		if !ok {
			continue
		}
		if err := a.boxAction(action); err != nil {
			if errors.Is(err, io.EOF) || a.ctx.Err() != nil {
				return err
			}
			if !errors.Is(err, errCancelled) {
				fmt.Fprintln(os.Stderr, "  Box:", err)
			}
		}
	}
}

// offerUpload runs after the local commit has released its lock. A failed
// connection or declined upload cannot turn a local success into data loss.
func (a *app) offerUpload(k record, pass []byte) {
	if a.localOnly || !a.tty {
		return
	}
	s, err := a.boxSettings()
	if err != nil || s.IP == "" || s.Offline {
		return
	}
	if a.client != nil && !s.sameAccount(a.server) {
		a.signOut()
	}
	yes, err := a.confirm("Sync " + k.Alias + " to " + s.Login + " @ " + s.endpoint() + " now?")
	if err != nil || !yes {
		return
	}
	if err = a.connectBox(false); err == nil {
		err = a.transfer("backup", k.Fingerprint, pass)
	}
	if errors.Is(err, box.ErrUnauthorized) {
		a.signOut()
	}
	if err != nil && !errors.Is(err, errCancelled) {
		fmt.Fprintln(os.Stderr, "  Saved locally. Retry using Box and sync.", err)
	}
}

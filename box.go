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
	IP         string              `json:"ip,omitempty"`
	Port       int                 `json:"port,omitempty"`
	CA         string              `json:"ca,omitempty"`
	Login      string              `json:"login,omitempty"`
	UserID     string              `json:"userId,omitempty"`
	TokenID    string              `json:"tokenId,omitempty"`
	Credential string              `json:"credential,omitempty"`
	Offline    bool                `json:"offline,omitempty"`
	LastSync   time.Time           `json:"lastSync,omitempty"`
	Marks      map[string]syncMark `json:"marks,omitempty"`
}

type syncMark struct {
	Reported string            `json:"reported,omitempty"`
	Reports  map[string]string `json:"reports,omitempty"`
	ID       string            `json:"id"`
	VaultID  string            `json:"vaultId"`
	Metadata string            `json:"metadata"`
	File     string            `json:"file"`
}

var credentialPattern = regexp.MustCompile("^(locked-)?[0-9a-f]{64}$")
var boxLogin = regexp.MustCompile("^[a-z][a-z0-9_-]{1,31}$")

func (s boxSettings) endpoint() string {
	return net.JoinHostPort(s.IP, strconv.Itoa(s.Port))
}

func (s boxSettings) sameAccount(other boxSettings) bool {
	return s.UserID != "" && s.UserID == other.UserID && s.IP == other.IP && s.Port == other.Port && s.CA == other.CA
}

// A logout or token replacement in another process invalidates cached access.
func (s boxSettings) sameGrant(other boxSettings) bool {
	return s.sameAccount(other) && s.TokenID == other.TokenID && s.Credential == other.Credential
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
	if json.Unmarshal(raw, &s) != nil || (s.IP == "" && !s.Offline) ||
		s.Credential != "" && (!credentialPattern.MatchString(s.Credential) || s.IP == "" || s.TokenID == "" || s.UserID == "") ||
		(s.IP != "" &&
			(checkBoxIP(s.IP) != nil || sshconfig.CheckPort(s.Port) != nil || (s.Login != "" || s.UserID != "") && (!boxLogin.MatchString(s.Login) || s.UserID == "") ||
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

// selectBox commits a new token reference before removing the previous one.
// A login may wait for approval, so check whether a different process
// changed the selected grant or signed out while the user was waiting.
func (a *app) selectBox(s boxSettings, client *box.Client, expected *boxSettings) error {
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	previous, loadErr := a.boxSettings()
	if expected != nil && (loadErr != nil || previous.endpoint() != expected.endpoint() ||
		previous.CA != expected.CA || previous.UserID != expected.UserID || previous.TokenID != expected.TokenID ||
		previous.Credential != expected.Credential || previous.Offline != expected.Offline) {
		return errors.New("Box settings changed during sign-in, reconnect to continue")
	}
	s.Marks = nil
	s.LastSync = time.Time{}
	if previous.UserID != "" && previous.UserID == s.UserID && previous.endpoint() == s.endpoint() {
		s.Marks, s.LastSync = previous.Marks, previous.LastSync
	}
	if err := a.writeBox(s); err != nil {
		return err
	}
	if previous.Credential != s.Credential {
		if e := a.removeToken(previous); e != nil {
			fmt.Fprintln(os.Stderr, e)
		}
	}
	if client == nil || client != a.client {
		a.signOut()
	}
	a.server, a.client = s, client
	return nil
}

func (a *app) signOut() {
	clear(a.access)
	a.access = nil
	if a.client != nil {
		a.client.Close()
		a.client = nil
	}
}

// boxAction is shared between shortcuts, the connection screen and scripts.
func (a *app) boxAction(action string) (result error) {
	if a.localOnly {
		return errors.New("Box is disabled for this --local session")
	}
	switch action {
	case "":
		return a.boxMenu()
	case "check":
		return a.diagnostics()
	case "connect":
		return a.configureBox(false)
	case "certificate":
		return a.configureBox(true)
	case "security":
		s, err := a.boxSettings()
		if err != nil {
			return err
		}
		if s.IP == "" || s.Offline {
			return errors.New("connect to a verified Box first")
		}
		url := "https://" + s.endpoint() + "/security"
		field("Manage", url)
		if !a.tty {
			return nil
		}
		if err := linkAction(a.ctx, url, false); err != nil {
			return errors.New("open the printed URL in your browser")
		}
		return nil
	case "token":
		return a.connectBox(true)
	case "login":
		return a.connectBox(false)
	case "store":
		return a.storeCurrentToken()
	case "offline", "logout":
		s, err := a.boxSettings()
		if err != nil {
			return err
		}
		a.signedOut = true
		a.health = boxHealth{}
		a.signOut()
		if action == "logout" {
			if s.IP == "" {
				return nil
			}
			s.Credential = ""
			fmt.Println("  Signed out. The token can still be revoked in Box Security.")
		} else {
			s.Offline = true
			fmt.Println("  Offline mode saved. Reconnect in Box settings to resume.")
		}
		return a.selectBox(s, nil, nil)
	case "backup", "restore", "sync", "migrate", "list":
	default:
		return errors.New("run sskeys --help for Box commands")
	}
	if err := a.connectBox(false); err != nil {
		return err
	}
	defer func() { a.dropEndedSession(result) }()
	if a.client.Scope == "public" {
		return fmt.Errorf("%w. Use A to authorize this server with a public key", box.ErrScope)
	}
	if action == "list" || (action == "sync" && a.client.Scope == "metadata") {
		return a.boxInventory()
	}
	if action == "sync" && a.client.Scope != "full" {
		return fmt.Errorf("two-way sync needs full access. Use the %s action instead", a.client.Scope)
	}
	if a.client.Scope != "full" && a.client.Scope != action && !(action == "migrate" && a.client.Scope == "restore") {
		return fmt.Errorf("%w. Choose a token with %s access in Box Security", box.ErrScope, action)
	}
	if action == "migrate" {
		return a.migrateBox()
	}
	return a.transfer(action, nil, nil)
}

// A replacement Box can reject migration while the selected Box remains
// compatible. Only update the selected server when its own session ended.
func (a *app) dropEndedSession(err error) {
	if a.client == nil || a.client.Active() {
		return
	}
	if errors.Is(err, box.ErrUpgrade) {
		a.observeBox(nil, err)
		return
	}
	a.signOut()
	a.signedOut = true
}

func (a *app) boxInventory() error {
	rows, err := a.client.List(a.ctx)
	if err != nil {
		return err
	}
	heading("Box / Inventory")
	for _, row := range rows {
		record := fromBox(row)
		field(row.Alias, record.target()+"   "+row.Status)
		printLinked(record)
	}
	fmt.Printf("  %d public records. No transfers.\n", len(rows))
	return nil
}

var connectionItems = []menuAction{
	{"1", "connect", "Set up server"},
	{"2", "certificate", "Certificate trust"},
	{"3", "token", "Enter an app token"},
	{"4", "check", "Run diagnostics"},
	{"5", "logout", "Sign out & forget"},
	{"6", "login", "Unlock / resume"},
	{"L", "list", "Box inventory"},
	{"B", "backup", "Back up keys"},
	{"R", "restore", "Restore keys"},
	{"S", "sync", "Compare & sync"},
	{"M", "migrate", "Move to new Box"},
	{"K", "store", "Save current token"},
	{"W", "security", "Open Box Security"},
	{"F", "offline", "Work offline"},
	{"0", "back", "Back"},
}

func (a *app) boxMenu() error {
	for {
		heading("Box / Connection settings")
		a.printBox()
		if s, _ := a.boxSettings(); s.IP != "" && !s.Offline {
			field("Manage", "https://"+s.endpoint()+"/security")
		}
		groups := []commandGroup{{"Connection", connectionItems[:6]}}
		if vault := a.available(connectionItems[6:11]); len(vault) > 0 {
			groups = append(groups, commandGroup{"Vault", vault})
		}
		groups = append(groups, commandGroup{"Session", connectionItems[11:]})
		choice, err := a.menuChoice(groups, false)
		if err != nil {
			return err
		}
		if choice == "" || choice == "back" || strings.EqualFold(choice, "q") {
			return nil
		}
		action := map[string]string{"c": "connect", "0": "back"}[strings.ToLower(choice)]
		for _, item := range connectionItems {
			if strings.EqualFold(item.key, choice) || strings.EqualFold(item.command, choice) {
				action = item.command
				break
			}
		}
		if action == "back" {
			return nil
		}
		if action == "" {
			fmt.Println("  Choose a listed shortcut.")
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
		if a.tty {
			if _, e := a.ask("Enter to return to Box settings", ""); e != nil && !errors.Is(e, errCancelled) {
				return e
			}
		}
	}
}

// offerUpload runs after the local commit has released its lock. A failed
// connection or declined upload cannot turn a local success into data loss.
func (a *app) offerUpload(k record, pass []byte) {
	if k.Sync == syncLocal || a.localOnly || !a.tty || a.signedOut || errors.Is(a.health.problem, box.ErrUpgrade) ||
		a.client != nil && a.client.Scope != "full" && a.client.Scope != "backup" {
		return
	}
	s, err := a.boxSettings()
	if err != nil || s.IP == "" || s.UserID == "" || s.Offline {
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
		if !s.sameAccount(a.server) || s.TokenID != a.server.TokenID {
			err = errors.New("account or token changed, review the destination again")
		} else if a.client.Scope != "backup" && a.client.Scope != "full" {
			err = box.ErrScope
		} else {
			err = a.transfer("backup", map[string]bool{k.Fingerprint: true}, pass)
		}
		a.dropEndedSession(err)
	}
	if err != nil && !errors.Is(err, errCancelled) {
		fmt.Fprintln(os.Stderr, "  Saved locally. Retry using Box and sync.", err)
	}
}

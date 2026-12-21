package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/50UM3N/sskeys/internal/box"

	"github.com/zalando/go-keyring"
)

const credentials = "sskeys"

// credentialID separates even identical addresses with different trust roots.
// It scopes the OS credential name and authenticates the local envelope.
func (s boxSettings) credentialID(caHash string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s.endpoint()+"/"+s.UserID+"/"+s.TokenID+"/"+caHash)))
}

func (s boxSettings) systemToken(caHash string) ([]byte, error) {
	id := s.credentialID(caHash)
	if s.Credential == "" || s.Credential != id {
		return nil, errors.New("no token for this Box and certificate")
	}
	value, err := keyring.Get(credentials, id)
	if err != nil {
		return nil, errors.New("unlock the system credential store or enter an app token")
	}
	token := []byte(value)
	if !box.ValidToken(token) {
		clear(token)
		return nil, errors.New("saved token is invalid, enter a new app token")
	}
	return token, nil
}

func (s boxSettings) removeSystemToken() error {
	if s.Credential == "" {
		return nil
	}
	if err := keyring.Delete(credentials, s.Credential); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return errors.New("could not remove the token from the system credential store")
	}
	return nil
}

// A missing keyring never implies consent to save a file.
func (a *app) rememberToken(s *boxSettings, token []byte, caHash string, device ed25519.PrivateKey) error {
	id := s.credentialID(caHash)
	if keyring.Set(credentials, id, string(token)) != nil {
		return a.offerTokenFile(s, token, caHash, device)
	}
	s.Credential = id
	return nil
}

// configureBox saves a verified server even if the user is still creating
// their first token. Certificate changes require a new explicit sign-in.
func (a *app) configureBox(certificateOnly bool) error {
	s, err := a.boxSettings()
	if err != nil && certificateOnly {
		return err
	}
	current := s.endpoint()
	if !certificateOnly || s.IP == "" {
		s, err = a.configureEndpoint(s)
		if err != nil {
			return err
		}
	}
	before := s.CA
	client, err := a.verifyBox(&s, certificateOnly)
	if err != nil {
		if s.endpoint() == current && errors.Is(err, box.ErrUpgrade) {
			a.observeBox(nil, err)
		}
		return err
	}
	if certificateOnly {
		defer client.Close()
	}
	if before != s.CA {
		s.Credential = ""
	}
	if err = a.selectBox(s, nil, nil); err != nil {
		client.Close()
		return err
	}
	printCatalog(client.APIVersion)
	a.observeBox(client, nil)
	if certificateOnly {
		return nil
	}
	if err = a.authenticate(s, client, false); err != nil {
		client.Close()
	}
	return err
}

// authenticate transfers ownership of a successful session to the app.
// The caller closes the client on failure. No remote login password prompt.
func (a *app) authenticate(s boxSettings, client *box.Client, fresh bool) error {
	auth, err := a.authorize(client, s, fresh, false)
	if err != nil {
		if errors.Is(err, box.ErrUpgrade) {
			a.observeBox(nil, err)
		}
		return err
	}
	defer clear(auth.token)
	if err = a.commitGrant(s, auth.settings, client); err != nil {
		return err
	}
	a.access = append([]byte(nil), auth.token...)
	a.signedOut = false
	field("Signed in", paint(good, client.LoginName)+"   "+client.Scope+" access")
	field("App token", auth.settings.tokenStorage())
	return nil
}

// commitGrant removes only a newly staged store on preference failure.
// A concurrent session may already use the same system keyring entry.
func (a *app) commitGrant(old, next boxSettings, client *box.Client) error {
	if err := a.selectBox(next, client, &old); err != nil {
		current, _ := a.boxSettings()
		if next.Credential != old.Credential && next.Credential != current.Credential {
			if e := a.removeToken(next); e != nil {
				fmt.Fprintln(os.Stderr, e)
			}
		}
		return err
	}
	return nil
}

type authorization struct {
	settings boxSettings
	token    []byte
}

func (a *app) authorize(client *box.Client, s boxSettings, fresh, temporary bool) (authorization, error) {
	var token []byte
	var err error
	var key ed25519.PrivateKey
	defer func() {
		clear(token)
		clear(key)
	}()
	if s.lockedToken() && !a.tty {
		return authorization{}, errors.New("use an interactive terminal to unlock or replace the encrypted app token")
	}
	saved := !fresh && s.Credential != ""
	switch {
	case saved && s.lockedToken():
		key, err = a.deviceKey(s, false)
		if err != nil {
			return authorization{}, errors.New("installation key missing. Rotate the token in Box Security and register with O → 3")
		}
		token, err = a.unlockToken(s, client.CAHash, key)
	case saved:
		token, err = s.systemToken(client.CAHash)
	default:
		field("App tokens", "https://"+s.endpoint()+"/security")
		token, err = a.secret("Box app token (hidden)", false)
	}
	if err != nil {
		return authorization{}, err
	}
	if len(token) == 0 {
		return authorization{}, errCancelled
	}
	if !box.ValidToken(token) {
		return authorization{}, errors.New("expected an sskeys app token from Box Security")
	}
	if key == nil {
		key, err = a.deviceKey(s, true)
		if err != nil {
			return authorization{}, err
		}
	}
	result, err := a.enroll(client, s, token, key)
	if err != nil {
		if errors.Is(err, box.ErrUnauthorized) {
			if saved && !temporary {
				a.discardSaved(s, token, client.CAHash)
			}
			return authorization{}, fmt.Errorf("token expired or revoked. Create another at https://%s/security", s.endpoint())
		}
		return authorization{}, err
	}
	replacing := len(result.ReplacementToken) > 0
	if saved && !replacing && (client.UserID != s.UserID || client.TokenID != s.TokenID) {
		return authorization{}, errors.New("saved Box account or grant changed, sign in again")
	}
	if replacing {
		clear(token)
		token = result.ReplacementToken
		fmt.Println("  Replacement approved. The old token has been revoked.")
	}
	s.UserID, s.Login, s.TokenID = client.UserID, client.LoginName, client.TokenID
	s.Offline = false
	if !saved || replacing {
		s.Credential = ""
		remember := saved
		if !saved && a.tty && !temporary {
			remember, err = a.confirm("Remember this token in the system credential store?")
			if err != nil && !errors.Is(err, errCancelled) {
				return authorization{}, err
			}
		}
		if remember {
			if err = a.rememberToken(&s, token, client.CAHash, key); err != nil && !errors.Is(err, errCancelled) {
				fmt.Fprintln(os.Stderr, "  Token storage:", err)
			}
		}
		if replacing && s.Credential == "" && temporary {
			fmt.Println("  Rotate the replacement token in Box Security before using this destination again.")
		} else if replacing && s.Credential == "" {
			fmt.Println("  Save this replacement token with O → K before exiting, or rotate it in Box Security later.")
		}
	}
	return authorization{s, append([]byte(nil), token...)}, nil
}

// discardSaved only changes the matching local token. A network error,
// cancelled approval or ended session never wipes an unrelated credential.
func (a *app) discardSaved(s boxSettings, failed []byte, caHash string) {
	lock, err := a.lock()
	if err != nil {
		return
	}
	defer lock.Close()
	current, err := a.boxSettings()
	if err != nil || current.Credential == "" || !current.sameGrant(s) {
		return
	}
	if !current.lockedToken() {
		actual, err := current.systemToken(caHash)
		defer clear(actual)
		if err != nil || !bytes.Equal(actual, failed) {
			return
		}
	}
	if err = a.removeToken(current); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	current.Credential = ""
	if err = a.writeBox(current); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

// connectBox uses a valid existing session, or exchanges a device-bound
// token on demand. Writes are never replayed after a lost response.
func (a *app) connectBox(fresh bool) error {
	s, err := a.boxSettings()
	if err != nil {
		return err
	}
	if s.IP == "" {
		return a.configureBox(false)
	}
	if s.Offline {
		yes, e := a.confirm("Leave offline mode and connect to Box?")
		if e != nil {
			return e
		}
		if !yes {
			return errCancelled
		}
	}
	if a.client != nil {
		if !s.sameGrant(a.server) {
			a.signOut()
		} else if !fresh {
			return a.checkSession()
		}
	}
	client, err := a.verifyBox(&s, false)
	if !errors.Is(err, errCancelled) {
		a.observeBox(client, err)
	}
	if err != nil {
		return err
	}
	printCatalog(client.APIVersion)
	if err = a.authenticate(s, client, fresh); err != nil {
		client.Close()
	}
	return err
}

// checkSession renews an elapsed short lifetime before an explicit operation.
// A session ended early by idle policy or by an operator requires consent
// and a new device proof. Never replay a request or override a revoked grant.
func (a *app) checkSession() error {
	token := append([]byte(nil), a.access...)
	defer clear(token)
	s := a.server
	caHash := a.client.CAHash
	if time.Now().Before(a.client.ExpiresAt) {
		err := a.probeSession(a.ctx)
		if !errors.Is(err, box.ErrUnauthorized) || !a.tty || len(token) == 0 {
			return err
		}
		ok, err := a.confirm("Box ended this session. Sign in again with the current app token?")
		if err != nil {
			return err
		}
		if !ok {
			return errCancelled
		}
	}
	a.signOut()
	ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
	defer cancel()
	client, err := box.Connect(ctx, s.IP, s.Port, s.CA, version)
	a.observeBox(client, err)
	if err != nil {
		return err
	}
	if client.CAHash != caHash {
		client.Close()
		a.observeBox(nil, box.ErrCertificate)
		return box.ErrCertificate
	}
	if err := a.resume(ctx, client, s, token); err != nil {
		client.Close()
		if errors.Is(err, box.ErrUpgrade) {
			a.observeBox(nil, err)
			return err
		}
		if errors.Is(err, box.ErrUnauthorized) {
			a.discardSaved(s, token, caHash)
		}
		return fmt.Errorf("session ended, use Box settings to sign in again: %w", err)
	}
	return nil
}

// resume is non-interactive. A different device can never be approved by
// a startup probe. Construct an approval only on explicit registration.
func (a *app) resume(ctx context.Context, client *box.Client, s boxSettings, token []byte) error {
	key, err := a.deviceKey(s, false)
	if err != nil {
		return err
	}
	defer clear(key)
	result, err := client.Exchange(ctx, token, key, "connect", "")
	if err != nil || result.Status != "ready" || client.UserID != s.UserID || client.TokenID != s.TokenID {
		if result.Status == "pending" {
			cancelRequest(client, token, key, result.RequestID)
		}
		if err != nil {
			return err
		}
		return errors.New("device registration needed, choose Box settings")
	}
	a.client, a.server = client, s
	a.access = append([]byte(nil), token...)
	a.signedOut = false
	return nil
}

func (a *app) enroll(client *box.Client, s boxSettings, token []byte, key ed25519.PrivateKey) (box.Approval, error) {
	result, err := client.Exchange(a.ctx, token, key, "connect", "")
	if err != nil {
		return result, err
	}
	if result.Status == "mismatch" {
		heading("This token belongs to another device")
		field("Device", box.DeviceName())
		fmt.Println("  [1] Replace device or recover after reinstall")
		fmt.Println("  [2] Create a separate token    [0] Cancel")
		choice, e := a.ask("Choose", "0")
		if e != nil {
			return result, e
		}
		if choice == "2" {
			return result, fmt.Errorf("create a token at https://%s/security and choose Sign in", s.endpoint())
		}
		if choice != "1" {
			return result, errCancelled
		}
		fmt.Println("  Approval rotates the token and signs out the old device.")
		result, err = client.Exchange(a.ctx, token, key, "replace", "")
		if err != nil {
			return result, err
		}
	}
	if result.Status == "pending" {
		return a.waitApproval(client, s, token, key, result)
	}
	if result.Status != "ready" {
		return result, errors.New("device approval was not granted")
	}
	return result, nil
}

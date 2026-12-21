package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/50UM3N/sskeys/internal/box"
	"github.com/50UM3N/sskeys/internal/private"
	"golang.org/x/crypto/scrypt"
)

// Each encrypted token gets its own file. Preferences refer to the digest
// of the sealed bytes, so replacing a token cannot overwrite an older save
// before the new preferences have been committed.
const (
	lockPrefix = "locked-"
	lockFormat = "sskeys-token-v1"
	saltBytes  = 16
	// v1 holds a 47-byte Box app token, a 96-bit GCM nonce and a 128-bit tag.
	lockBytes = len(lockFormat) + saltBytes + 47 + 12 + 16
)

func (s boxSettings) lockedToken() bool {
	return strings.HasPrefix(s.Credential, lockPrefix)
}

func (s boxSettings) tokenStorage() string {
	switch {
	case s.lockedToken():
		return "Encrypted locally"
	case s.Credential != "":
		return "System credential store"
	default:
		return "This run only"
	}
}

func checkUnlockPassphrase(pass []byte) error {
	if !utf8.Valid(pass) || utf8.RuneCount(bytes.TrimSpace(pass)) < 12 || len(pass) > 256 || box.ValidToken(bytes.TrimSpace(pass)) {
		return errors.New("use a separate unlock passphrase of at least 12 characters and at most 256 bytes")
	}
	return nil
}

// Costs are fixed by the format. The file cannot choose memory or CPU use.
// The standard library generates and prefixes the random GCM nonce.
func tokenCipher(pass, salt []byte) (cipher.AEAD, error) {
	if err := checkUnlockPassphrase(pass); err != nil {
		return nil, err
	}
	raw, err := scrypt.Key(pass, salt, 1<<17, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Bind the envelope to the exact verified endpoint, trust roots, account,
// grant and signing identity. The installation's private seed stays separate.
func (s boxSettings) tokenContext(caHash string, device ed25519.PrivateKey) []byte {
	return append([]byte(lockFormat+"\x00"+s.credentialID(caHash)), device.Public().(ed25519.PublicKey)...)
}

func (a *app) sealToken(s *boxSettings, token, pass []byte, caHash string, device ed25519.PrivateKey) error {
	if !box.ValidToken(token) || len(device) != ed25519.PrivateKeySize {
		return errors.New("invalid Box token or installation key")
	}
	data := make([]byte, len(lockFormat)+saltBytes)
	copy(data, lockFormat)
	salt := data[len(lockFormat):]
	rand.Read(salt)
	gcm, err := tokenCipher(pass, salt)
	if err != nil {
		return err
	}
	data = gcm.Seal(data, nil, token, s.tokenContext(caHash, device))
	ref := lockPrefix + digest(data)
	lock, err := a.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := private.Create(filepath.Join(a.dir, ref+".enc"), data); err != nil {
		return errors.New("cannot save an encrypted token in the private sskeys directory")
	}
	s.Credential = ref
	return nil
}

var errTokenLocked = errors.New("cannot unlock the token. Retry with O → 6 or enter a valid token with O → 3. If lost, rotate it in Box Security")

// openToken rejects missing or substituted files and never calls the
// server with unauthenticated plaintext. Wrong passwords preserve the file.
func (a *app) openToken(s boxSettings, pass []byte, caHash string, device ed25519.PrivateKey) ([]byte, error) {
	if !s.lockedToken() || !credentialPattern.MatchString(s.Credential) || len(device) != ed25519.PrivateKeySize {
		return nil, errTokenLocked
	}
	data, err := private.Read(filepath.Join(a.dir, s.Credential+".enc"))
	const start = len(lockFormat) + saltBytes
	if err != nil || len(data) != lockBytes || !bytes.HasPrefix(data, []byte(lockFormat)) ||
		lockPrefix+digest(data) != s.Credential {
		return nil, errTokenLocked
	}
	gcm, err := tokenCipher(pass, data[len(lockFormat):start])
	if err != nil {
		return nil, errTokenLocked
	}
	token, err := gcm.Open(nil, nil, data[start:], s.tokenContext(caHash, device))
	if err != nil || !box.ValidToken(token) {
		clear(token)
		return nil, errTokenLocked
	}
	return token, nil
}

func (a *app) unlockToken(s boxSettings, caHash string, device ed25519.PrivateKey) ([]byte, error) {
	if !a.tty {
		return nil, errors.New("unlock the local token in an interactive terminal")
	}
	pass, err := a.secret("Local token passphrase (hidden, Enter to cancel)", false)
	defer clear(pass)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errCancelled
	}
	return a.openToken(s, pass, caHash, device)
}

// offerTokenFile is a second, independent opt-in when the OS store fails.
// Unlock passphrases stay on this machine and are never cached.
func (a *app) offerTokenFile(s *boxSettings, token []byte, caHash string, device ed25519.PrivateKey) error {
	if !a.tty {
		return nil
	}
	fmt.Println("  System credential store unavailable. You can encrypt this app token")
	fmt.Println("  on this machine and unlock it when you next use Box.")
	ok, err := a.confirm("Save an encrypted token on this machine?")
	if err != nil || !ok {
		return err
	}
	fmt.Println("  Choose a unique local passphrase with 12 or more characters.")
	fmt.Println("  Keep it separate from your Box password, app token and SSH keys.")
	pass, err := a.passphrase("New local token passphrase (hidden)", checkUnlockPassphrase)
	defer clear(pass)
	if err != nil {
		return err
	}
	return a.sealToken(s, token, pass, caHash, device)
}

// storeCurrentToken lets a signed-in operator opt in after declining the
// initial prompt. Saving a credential must never require copying it back out.
func (a *app) storeCurrentToken() error {
	if !a.tty {
		return errors.New("saving an app token requires an interactive terminal")
	}
	s, err := a.boxSettings()
	if err != nil {
		return err
	}
	if s.Credential != "" {
		field("Already saved", s.tokenStorage()+"   O → 6  Unlock or resume")
		return nil
	}
	if a.client == nil || s.Offline || !a.server.sameGrant(s) {
		return a.connectBox(false)
	}
	if err := a.checkSession(); err != nil {
		return err
	}
	if !box.ValidToken(a.access) {
		return errors.New("sign in with an app token first")
	}
	ok, err := a.confirm("Remember this token in the system credential store?")
	if err != nil || !ok {
		return err
	}
	device, err := a.deviceKey(s, false)
	if err != nil {
		return err
	}
	defer clear(device)
	next := s
	if err := a.rememberToken(&next, a.access, a.client.CAHash, device); err != nil {
		return err
	}
	if next.Credential != "" {
		if err := a.commitGrant(s, next, a.client); err != nil {
			return err
		}
	}
	field("App token", next.tokenStorage())
	return nil
}

func (a *app) removeToken(s boxSettings) error {
	if !s.lockedToken() {
		return s.removeSystemToken()
	}
	if !credentialPattern.MatchString(s.Credential) {
		return errors.New("invalid local token reference")
	}
	if err := os.Remove(filepath.Join(a.dir, s.Credential+".enc")); err != nil && !os.IsNotExist(err) {
		return errors.New("could not remove the local encrypted token. Revoke the app token in Box Security")
	}
	return nil
}

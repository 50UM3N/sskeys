// Package backup handles the portable, signed envelope for one SSH identity.
// File handling, destination checks and terminal prompts live in the CLI.
package backup

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/50UM3N/sskeys/internal/identity"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"
)

const format = "sskeys-backup-v1"

var invalid = errors.New("invalid or altered sskeys backup")

// Entry is the public export allowlist. Its JSON field order is signed.
// A pointer preserves an explicit false for read-only GitHub deployments.
type Entry struct {
	Alias      string `json:"alias"`
	Purpose    string `json:"purpose"`
	PublicKey  string `json:"publicKey"`
	Host       string `json:"host,omitempty"`
	User       string `json:"user,omitempty"`
	Port       int    `json:"port,omitempty"`
	ProxyJump  string `json:"proxyJump,omitempty"`
	Repository string `json:"repository,omitempty"`
	Write      *bool  `json:"writeAccessRequested,omitempty"`
}

// envelope uses standard padded base64 for every binary field. The format
// fixes all work factors, nonce and key sizes independently of the input.
type envelope struct {
	Format     string `json:"format"`
	Key        Entry  `json:"key"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
	Signature  []byte `json:"signature"`
}

// signed binds the destination and encrypted seed to the SSH identity.
func (e envelope) signed() ([]byte, error) {
	key, err := json.Marshal(e.Key)
	if err != nil {
		return nil, err
	}
	encode := base64.StdEncoding.EncodeToString
	return []byte(strings.Join([]string{format, string(key), encode(e.Salt), encode(e.Nonce), encode(e.Ciphertext)}, "\n")), nil
}

// CheckPassphrase applies the v1 recovery limits before expensive key derivation.
func CheckPassphrase(pass []byte) error {
	if len(pass) < 12 || len(pass) > 256 || len(bytes.TrimSpace(pass)) == 0 {
		return errors.New("use a recovery passphrase of 12 to 256 bytes")
	}
	return nil
}

// derive uses a fixed 128 MiB scrypt cost and a 256-bit AES key.
func derive(pass, salt []byte) (cipher.AEAD, error) {
	if err := CheckPassphrase(pass); err != nil {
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
	return cipher.NewGCM(block)
}

// Seal binds a recovery secret to the corresponding canonical public key.
func Seal(entry Entry, key crypto.Signer, pass []byte) ([]byte, error) {
	seed, err := identity.RecoveryBytes(key)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))) != entry.PublicKey {
		return nil, errors.New("private key does not match the public key")
	}
	e := envelope{Format: format, Key: entry, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	rand.Read(e.Salt)
	rand.Read(e.Nonce)
	aead, err := derive(pass, e.Salt)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = aead.Seal(nil, e.Nonce, seed, []byte(format))
	message, err := e.signed()
	if err != nil {
		return nil, err
	}
	e.Signature, err = identity.Sign(key, message)
	if err != nil {
		return nil, err
	}
	return json.Marshal(e)
}

// Verified holds a signature-checked file for opening.
type Verified struct {
	file        envelope
	public      ssh.PublicKey
	fingerprint string
}

// Parse accepts only the canonical envelope, ignoring whitespace. Comparing
// its re-encoding rejects duplicate fields, nulls, unknown names, unexpected
// escapes and noncanonical base64. Verify before prompting for any secret.
func Parse(raw []byte) (Verified, error) {
	var e envelope
	var compact bytes.Buffer
	if len(raw) > 16384 || json.Compact(&compact, raw) != nil || json.Unmarshal(raw, &e) != nil ||
		e.Format != format || len(e.Salt) != 16 || len(e.Nonce) != 12 || len(e.Ciphertext) < 17 || len(e.Ciphertext) > 8192 || len(e.Signature) > 1024 {
		return Verified{}, invalid
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return Verified{}, invalid
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.Key.PublicKey))
	if err != nil || pub.Type() == ssh.KeyAlgoED25519 && len(e.Ciphertext) != 48 || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) != e.Key.PublicKey {
		return Verified{}, invalid
	}
	key, keyErr := identity.Public(pub)
	message, err := e.signed()
	if keyErr != nil || err != nil || !identity.Verify(key, message, e.Signature) {
		return Verified{}, invalid
	}
	return Verified{file: e, public: pub, fingerprint: ssh.FingerprintSHA256(pub)}, nil
}

// Entry returns the signed public metadata for validation and review.
func (v Verified) Entry() Entry { return v.file.Key }

// Fingerprint identifies the public key used to verify this file.
func (v Verified) Fingerprint() string { return v.fingerprint }

// Open authenticates the ciphertext and derives the same public key that
// verified the signature. Callers clear the returned private key after use.
func (v Verified) Open(pass []byte) (crypto.Signer, error) {
	e := v.file
	if v.public == nil {
		return nil, invalid
	}
	aead, err := derive(pass, e.Salt)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, e.Nonce, e.Ciphertext, []byte(format))
	if err != nil {
		return nil, errors.New("incorrect recovery passphrase or damaged backup")
	}
	defer clear(seed)
	key, err := identity.Recover(seed, v.public)
	if err != nil {
		return nil, invalid
	}
	return key, nil
}

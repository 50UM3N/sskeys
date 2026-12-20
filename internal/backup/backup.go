// Package backup handles the portable, signed envelope for one Ed25519 seed.
// File handling, destination checks and terminal prompts live in the CLI.
package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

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

// Seal encrypts exactly the seed. Its freshly derived public key must agree
// with both the private key's embedded public half and the public export.
func Seal(entry Entry, key ed25519.PrivateKey, pass []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("expected an Ed25519 private key")
	}
	seed := key.Seed()
	defer clear(seed)
	derived := ed25519.NewKeyFromSeed(seed)
	defer clear(derived)
	public, err := ssh.NewPublicKey(derived.Public())
	if err != nil || !key.Equal(derived) || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))) != entry.PublicKey {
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
	e.Signature = ed25519.Sign(derived, message)
	return json.Marshal(e)
}

// Verified holds a signature-checked file for opening.
type Verified struct {
	file        envelope
	public      ed25519.PublicKey
	fingerprint string
}

// Parse accepts only the canonical envelope, ignoring whitespace. Comparing
// its re-encoding rejects duplicate fields, nulls, unknown names, unexpected
// escapes and noncanonical base64. Verify before prompting for any secret.
func Parse(raw []byte) (Verified, error) {
	var e envelope
	var compact bytes.Buffer
	if len(raw) > 4096 || json.Compact(&compact, raw) != nil || json.Unmarshal(raw, &e) != nil ||
		e.Format != format || len(e.Salt) != 16 || len(e.Nonce) != 12 || len(e.Ciphertext) != 48 || len(e.Signature) != ed25519.SignatureSize {
		return Verified{}, invalid
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return Verified{}, invalid
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.Key.PublicKey))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) != e.Key.PublicKey {
		return Verified{}, invalid
	}
	cryptoKey, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return Verified{}, invalid
	}
	key, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	message, err := e.signed()
	if !ok || len(key) != ed25519.PublicKeySize || err != nil || !ed25519.Verify(key, message, e.Signature) {
		return Verified{}, invalid
	}
	return Verified{file: e, public: key, fingerprint: ssh.FingerprintSHA256(pub)}, nil
}

// Entry returns the signed public metadata for validation and review.
func (v Verified) Entry() Entry { return v.file.Key }

// Fingerprint identifies the public key used to verify this file.
func (v Verified) Fingerprint() string { return v.fingerprint }

// Open authenticates the ciphertext and derives the same public key that
// verified the signature. Callers clear the returned private key after use.
func (v Verified) Open(pass []byte) (ed25519.PrivateKey, error) {
	e := v.file
	if len(v.public) != ed25519.PublicKeySize {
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
	key := ed25519.NewKeyFromSeed(seed)
	if !v.public.Equal(key.Public()) {
		clear(key)
		return nil, invalid
	}
	return key, nil
}

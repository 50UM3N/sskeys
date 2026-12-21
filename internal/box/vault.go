package box

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	secretPrefix = "sskeys-v2:secret:"
	maxSecret    = 64 << 10
	keyBytes     = 32
)

var errSecret = errors.New("Box vault copy is damaged or does not match this SSH identity")

// wrapped carries the app-token-protected key for one immutable Box user ID.
type wrapped struct {
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Secret is the only representation of a private key accepted by Save.
type Secret struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Signature  string `json:"signature"`
}

// Material lives only inside the encrypted payload. Preserve the original
// OpenSSH file including its own passphrase protection and creation time.
type Material struct {
	PrivateKey string    `json:"privateKey"`
	Passphrase string    `json:"passphrase"`
	CreatedAt  time.Time `json:"createdAt"`
}

// decode rejects line breaks, noncanonical padding and invalid lengths.
func decode(value string, min, max int) ([]byte, bool) {
	if len(value) > base64.StdEncoding.EncodedLen(max) || strings.ContainsAny(value, "\r\n") {
		return nil, false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	return data, err == nil && len(data) >= min && len(data) <= max
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != keyBytes {
		return nil, ErrUnauthorized
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// unlock uses v2's fixed parameters for interoperability with Web Crypto.
// Neither the server response nor a file can change the work factor.
func (w wrapped) unlock(token, userID string) ([]byte, error) {
	salt, validSalt := decode(w.Salt, 16, 16)
	nonce, validNonce := decode(w.Nonce, 12, 12)
	ciphertext, validData := decode(w.Ciphertext, keyBytes+16, keyBytes+16)
	if !validSalt || !validNonce || !validData {
		return nil, errResponse
	}
	key, err := pbkdf2.Key(sha256.New, token, salt, 600000, keyBytes)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	vault, err := aead.Open(nil, nonce, ciphertext, []byte("sskeys-v2:wrap:"+userID))
	if err != nil {
		return nil, errors.New("the Box app token could not unlock this vault, keep the local copies")
	}
	return vault, nil
}

// identity verifies the exact Ed25519 public wire data used as the sync ID.
func identity(line, fingerprint string) (ed25519.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(pub) != fingerprint ||
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) != line {
		return nil, errSecret
	}
	cryptoKey, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errSecret
	}
	key, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errSecret
	}
	return key, nil
}

// checkKey reconstructs the key from its seed before trusting its public half.
func checkKey(key ed25519.PrivateKey, fingerprint string) bool {
	if len(key) != ed25519.PrivateKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	pub, err := ssh.NewPublicKey(derived.Public())
	return err == nil && derived.Equal(key) && ssh.FingerprintSHA256(pub) == fingerprint
}

// validFile excludes extra data, other PEM types and text that JSON would
// silently replace during encoding.
func (m Material) validFile() bool {
	if m.CreatedAt.IsZero() || !utf8.ValidString(m.Passphrase) || !utf8.ValidString(m.PrivateKey) ||
		!strings.HasPrefix(m.PrivateKey, "-----BEGIN OPENSSH PRIVATE KEY-----") || strings.Count(m.PrivateKey, "-----BEGIN ") != 1 {
		return false
	}
	block, rest := pem.Decode([]byte(m.PrivateKey))
	if block == nil {
		return false
	}
	defer clear(block.Bytes)
	return block.Type == "OPENSSH PRIVATE KEY" && len(block.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0
}

func (s Secret) signed(fingerprint string) []byte {
	return []byte(secretPrefix + fingerprint + "\n" + s.Nonce + "\n" + s.Ciphertext)
}

// Seal signs the encrypted bytes with the identity unlocked by the caller.
// A new random nonce is required even for a repeat backup of the same file.
func (c *Client) Seal(fingerprint string, key ed25519.PrivateKey, data Material) (Secret, error) {
	if err := c.authorize("save"); err != nil {
		return Secret{}, err
	}
	aead, err := gcm(c.vault)
	if err != nil {
		return Secret{}, err
	}
	if !checkKey(key, fingerprint) || !data.validFile() {
		return Secret{}, errors.New("invalid OpenSSH key, fingerprint or UTF-8 passphrase")
	}
	plain, err := json.Marshal(data)
	if err != nil {
		return Secret{}, errSecret
	}
	defer clear(plain)
	if len(plain)+aead.Overhead() > maxSecret {
		return Secret{}, errors.New("encrypted key exceeds the Box vault size limit")
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	encode := base64.StdEncoding.EncodeToString
	s := Secret{
		Nonce:      encode(nonce),
		Ciphertext: encode(aead.Seal(nil, nonce, plain, []byte(secretPrefix+fingerprint))),
	}
	s.Signature = encode(ed25519.Sign(key, s.signed(fingerprint)))
	return s, nil
}

// decrypt verifies account encryption and the SSH identity's signature
// before any private key data is parsed.
func (c *Client) decrypt(fingerprint, publicKey string, s Secret) (Material, error) {
	if err := c.authorize("read"); err != nil {
		return Material{}, err
	}
	aead, err := gcm(c.vault)
	if err != nil {
		return Material{}, err
	}
	key, err := identity(publicKey, fingerprint)
	if err != nil {
		return Material{}, err
	}
	nonce, validNonce := decode(s.Nonce, aead.NonceSize(), aead.NonceSize())
	ciphertext, validData := decode(s.Ciphertext, aead.Overhead()+1, maxSecret)
	signature, validSig := decode(s.Signature, ed25519.SignatureSize, ed25519.SignatureSize)
	if !validNonce || !validData || !validSig || !ed25519.Verify(key, s.signed(fingerprint), signature) {
		return Material{}, errSecret
	}
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(secretPrefix+fingerprint))
	if err != nil {
		return Material{}, errSecret
	}
	defer clear(plain)
	var m Material
	if !utf8.Valid(plain) || json.Unmarshal(plain, &m) != nil || !m.validFile() {
		return Material{}, errSecret
	}
	return m, nil
}

// verified requires the recovered passphrase to unlock the selected key.
// The caller clears the returned signing key after use.
func (c *Client) verified(fingerprint, publicKey string, s Secret) (Material, ed25519.PrivateKey, error) {
	m, err := c.decrypt(fingerprint, publicKey, s)
	if err != nil {
		return Material{}, nil, err
	}
	file := []byte(m.PrivateKey)
	defer clear(file)
	var parsed any
	if m.Passphrase == "" {
		parsed, err = ssh.ParseRawPrivateKey(file)
	} else {
		pass := []byte(m.Passphrase)
		defer clear(pass)
		parsed, err = ssh.ParseRawPrivateKeyWithPassphrase(file, pass)
	}
	k, ok := parsed.(*ed25519.PrivateKey)
	if err != nil || !ok {
		return Material{}, nil, errSecret
	}
	if !checkKey(*k, fingerprint) {
		clear(*k)
		return Material{}, nil, errSecret
	}
	return m, *k, nil
}

// Open returns the original material only after verifying that its private
// key derives the fingerprint shown during the restore preview.
func (c *Client) Open(fingerprint, publicKey string, s Secret) (Material, error) {
	m, key, err := c.verified(fingerprint, publicKey, s)
	clear(key)
	return m, err
}

// Reencrypt unlocks the original SSH file once, signs a fresh envelope for
// the destination account and returns the original material for comparison
// with a verified read-back. The two account keys never leave their clients.
func (c *Client) Reencrypt(target *Client, k Key, encrypted Secret) (Secret, Material, error) {
	m, key, err := c.verified(k.Fingerprint, k.PublicKey, encrypted)
	if err != nil {
		return Secret{}, Material{}, err
	}
	defer clear(key)
	next, err := target.Seal(k.Fingerprint, key, m)
	if err != nil {
		return Secret{}, Material{}, err
	}
	return next, m, nil
}

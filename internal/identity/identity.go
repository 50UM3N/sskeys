// Package identity centralizes accepted SSH key types and the signatures
// shared by local recovery files and encrypted Box vault entries.
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"

	"golang.org/x/crypto/ssh"
)

var unsupported = errors.New("use Ed25519, two-prime RSA (2048 to 8192 bits), or NIST P-256, P-384 or P-521 ECDSA")

// Public accepts only ordinary SSH authentication keys, never certificates.
func Public(key ssh.PublicKey) (crypto.PublicKey, error) {
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
	default:
		return nil, unsupported
	}
	p, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return nil, unsupported
	}
	pub := p.CryptoPublicKey()
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return k, nil
		}
	case *rsa.PublicKey:
		if k.N.Bit(0) == 1 && k.N.BitLen() >= 2048 && k.N.BitLen() <= 8192 && k.E >= 3 && k.E <= 0xffffff && k.E%2 == 1 {
			return k, nil
		}
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521() {
			return k, nil
		}
	}
	return nil, unsupported
}

// FileName preserves the original Ed25519 paths. Hash other wire keys
// because their first bytes are fixed algorithm and curve identifiers.
func FileName(pub ssh.PublicKey) string {
	if k, ok := pub.(ssh.CryptoPublicKey); ok {
		if ed, ok := k.CryptoPublicKey().(ed25519.PublicKey); ok {
			return "id_ed25519_" + hex.EncodeToString(ed[:8])
		}
	}
	sum := sha256.Sum256(pub.Marshal())
	return "id_ssh_" + hex.EncodeToString(sum[:16])
}

// Parse only exposes a missing-passphrase signal to the caller. Never
// interpolate a parser error, input file or passphrase into a diagnostic.
func Parse(raw, pass []byte, expected string) (crypto.Signer, error) {
	var parsed any
	var err error
	if len(pass) == 0 {
		parsed, err = ssh.ParseRawPrivateKey(raw)
	} else {
		parsed, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, pass)
	}
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		return nil, protected
	}
	if err != nil {
		return nil, errors.New("cannot open SSH private key, check the file format and passphrase")
	}
	if ed, ok := parsed.(*ed25519.PrivateKey); ok {
		parsed = *ed
	}
	return validate(parsed, expected)
}

func validate(parsed any, expected string) (crypto.Signer, error) {
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, unsupported
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return nil, unsupported
	}
	if _, err = Public(pub); err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		derived := ed25519.NewKeyFromSeed(k.Seed())
		defer clear(derived)
		if !k.Equal(derived) {
			clear(k)
			return nil, errors.New("inconsistent private key")
		}
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 || k.Validate() != nil {
			return nil, unsupported
		}
	case *ecdsa.PrivateKey:
		if !k.Curve.IsOnCurve(k.X, k.Y) || k.D.Sign() <= 0 || k.D.Cmp(k.Params().N) >= 0 {
			return nil, unsupported
		}
		x, y := k.ScalarBaseMult(k.D.Bytes())
		if x.Cmp(k.X) != 0 || y.Cmp(k.Y) != 0 {
			return nil, errors.New("inconsistent private key")
		}
	default:
		return nil, unsupported
	}
	if expected != "" && ssh.FingerprintSHA256(pub) != expected {
		Clear(key)
		return nil, errors.New("private file does not match this identity")
	}
	return key, nil
}

// Clear releases mutable Ed25519 data. Other signers are owned by Go.
func Clear(key crypto.Signer) {
	if ed, ok := key.(ed25519.PrivateKey); ok {
		clear(ed)
	}
}

// RecoveryBytes retains the original v1 seed layout for Ed25519.
func RecoveryBytes(key crypto.Signer) ([]byte, error) {
	if k, ok := key.(ed25519.PrivateKey); ok {
		return k.Seed(), nil
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

func Recover(data []byte, pub ssh.PublicKey) (crypto.Signer, error) {
	var key any
	if pub.Type() == ssh.KeyAlgoED25519 {
		if len(data) != ed25519.SeedSize {
			return nil, unsupported
		}
		key = ed25519.NewKeyFromSeed(data)
	} else {
		var err error
		key, err = x509.ParsePKCS8PrivateKey(data)
		if err != nil {
			return nil, unsupported
		}
	}
	return validate(key, ssh.FingerprintSHA256(pub))
}

// Sign uses Ed25519 over the original message, or SHA-256 with PKCS#1 v1.5
// or fixed-width IEEE P1363 ECDSA for interoperable Web Crypto verification.
func Sign(key crypto.Signer, msg []byte) ([]byte, error) {
	hash := sha256.Sum256(msg)
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg), nil
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, hash[:])
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, hash[:])
		if err != nil {
			return nil, err
		}
		n := (k.Params().BitSize + 7) / 8
		sig := make([]byte, n*2)
		r.FillBytes(sig[:n])
		s.FillBytes(sig[n:])
		return sig, nil
	}
	return nil, unsupported
}

func Verify(pub crypto.PublicKey, msg, sig []byte) bool {
	hash := sha256.Sum256(msg)
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, hash[:], sig) == nil
	case *ecdsa.PublicKey:
		n := (k.Params().BitSize + 7) / 8
		return len(sig) == 2*n && ecdsa.Verify(k, hash[:], new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:]))
	}
	return false
}

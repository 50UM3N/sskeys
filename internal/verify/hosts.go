package verify

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/50UM3N/sskeys/internal/private"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var errHostChanged = errors.New("unexpected host key")

// GitHub publishes the SSH host keys for github.com here:
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
var githubPins = map[string]string{
	ssh.KeyAlgoED25519:  "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
	ssh.KeyAlgoECDSA256: "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
	ssh.KeyAlgoRSA:      "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
}

// Match the SSH config writer's policy on directories, symlinks and
// permissions. Treat missing files as empty, never ignore unreadable ones.
func hostKeys(dir string) (ssh.HostKeyCallback, error) {
	if !filepath.IsAbs(dir) {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(dir, "known_hosts")
	for _, name := range []string{dir, path} {
		info, err := os.Lstat(name)
		if os.IsNotExist(err) {
			return knownhosts.New()
		}
		if err != nil {
			return nil, err
		}
		if (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) ||
			(name == dir && !info.IsDir()) || (name == path && (!info.Mode().IsRegular() || info.Size() > 4<<20)) {
			return nil, os.ErrPermission
		}
	}
	return knownhosts.New(path)
}

// The knownhosts callback returns the algorithms recorded for this exact
// address in KeyError.Want. Prefer those over unrecorded server alternatives.
// This lookup is local only and never substitutes for the handshake check.
func (t Target) preferredKeys(trusted ssh.HostKeyCallback, supported []string) []string {
	var recorded *knownhosts.KeyError
	var preferred []string
	err := trusted(t.address(), &net.TCPAddr{}, t.Signer.PublicKey())
	if errors.As(err, &recorded) {
		for _, known := range recorded.Want {
			alg := known.Key.Type()
			if alg == ssh.KeyAlgoRSA {
				preferred = append(preferred, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			} else {
				preferred = append(preferred, alg)
			}
		}
	}
	if len(preferred) == 0 {
		preferred = []string{ssh.KeyAlgoED25519}
	}
	slices.SortStableFunc(supported, func(a, b string) int {
		return slices.Index(preferred, b) - slices.Index(preferred, a)
	})
	return supported
}

type newHost struct {
	address string
	key     ssh.PublicKey
	github  bool
}

func (*newHost) Error() string { return "unknown host" }

// Require a GitHub pin even on first use. A changed local record or
// revocation always blocks authentication, even with a matching pin.
func checkHost(trusted ssh.HostKeyCallback, interactive bool) ssh.HostKeyCallback {
	return func(address string, remote net.Addr, key ssh.PublicKey) error {
		github := address == "github.com:22"
		if github && githubPins[key.Type()] != ssh.FingerprintSHA256(key) {
			return errHostChanged
		}
		err := trusted(address, remote, key)
		if err == nil {
			return nil
		}
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) || len(mismatch.Want) != 0 {
			return errHostChanged
		}
		if github && !interactive {
			return nil
		}
		return &newHost{address, key, github}
	}
}

// Recheck after the prompt, then append one hashed OpenSSH entry. Never
// replace a file belonging to another tool or overwrite a previous key.
func (h *newHost) remember(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	trusted, err := hostKeys(dir)
	if err != nil {
		return err
	}
	err = checkHost(trusted, true)(h.address, &net.TCPAddr{}, h.key)
	var unknown *newHost
	if !errors.As(err, &unknown) {
		return err
	}
	path := filepath.Join(dir, "known_hosts")
	hash := knownhosts.HashHostname(knownhosts.Normalize(h.address))
	line := knownhosts.Line([]string{hash}, h.key) + "\n"
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return private.Create(path, []byte(line))
	}
	if err != nil || !info.Mode().IsRegular() {
		return os.ErrPermission
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Size()+int64(len(line))+1 > 4<<20 {
		return os.ErrPermission
	}
	if current.Size() != 0 {
		var tail [1]byte
		if _, err := f.ReadAt(tail[:], current.Size()-1); err != nil {
			return err
		}
		if tail[0] != '\n' {
			line = "\n" + line
		}
	}
	if _, err := f.WriteString(line); err != nil {
		return err
	}
	return f.Sync()
}

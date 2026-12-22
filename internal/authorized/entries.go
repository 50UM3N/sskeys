// Package authorized edits the current account's OpenSSH authorized_keys.
// Existing lines stay byte-for-byte intact unless selected for removal.
package authorized

import (
	"bytes"
	"errors"
	"strings"

	"github.com/50UM3N/sskeys/internal/identity"
	"golang.org/x/crypto/ssh"
)

// Entry intentionally omits options and comments. They can contain shell
// commands, confidential data and terminal escape sequences.
type Entry struct {
	Line                   int
	Algorithm, Fingerprint string
	Restricted             bool
	start, end             int
}

// Public accepts exactly one plain public key. Rejecting options matters:
// silently dropping a restriction could grant broader access than intended.
func Public(input []byte) (ssh.PublicKey, error) {
	line := bytes.TrimSpace(input)
	pub, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	fields := bytes.Fields(line)
	if err != nil || len(line) > 8192 || bytes.ContainsAny(line, "\r\n\x00") ||
		len(options) != 0 || len(rest) != 0 || len(fields) < 2 ||
		!bytes.Equal(bytes.Join(fields[:2], []byte(" ")), bytes.TrimSpace(ssh.MarshalAuthorizedKey(pub))) {
		return nil, errors.New("provide one plain OpenSSH public key, without options, certificates or private data")
	}
	if _, err := identity.Public(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// Entries skips comments and unsupported lines without exposing their text.
func (s *Snapshot) Entries() (entries []Entry, unknown int) {
	start, lineNumber := 0, 0
	for line := range bytes.SplitAfterSeq(s.data, []byte("\n")) {
		lineNumber++
		offset := start
		start += len(line)
		clean := bytes.TrimSpace(line)
		if len(clean) == 0 || clean[0] == '#' {
			continue
		}
		key, _, opts, _, err := ssh.ParseAuthorizedKey(clean)
		if err != nil {
			unknown++
			continue
		}
		entries = append(entries, Entry{Line: lineNumber, Algorithm: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Restricted: len(opts) > 0, start: offset, end: start})
	}
	return entries, unknown
}

// Match treats a restricted or duplicate entry as present too. Refuse a
// possibly matching unsupported line instead of appending an unrestricted key.
func (s *Snapshot) Match(pub ssh.PublicKey) (*Entry, error) {
	fp := ssh.FingerprintSHA256(pub)
	entries, _ := s.Entries()
	for _, entry := range entries {
		if entry.Fingerprint == fp {
			return &entry, nil
		}
	}
	blob := bytes.Fields(ssh.MarshalAuthorizedKey(pub))[1]
	for line := range bytes.SplitSeq(s.data, []byte("\n")) {
		stripped := bytes.TrimSpace(line)
		if len(stripped) > 0 && stripped[0] != '#' && bytes.Contains(stripped, bytes.TrimRight(blob, "=")) {
			return nil, errors.New("a possible match is already present, review authorized_keys manually")
		}
	}
	return nil, nil
}

// Add appends only a canonical public line. Both comments and key source
// labels remain local to the review and never affect SSH permissions.
func (s *Snapshot) Add(pub ssh.PublicKey) error {
	if _, err := identity.Public(pub); err != nil {
		return err
	}
	if found, err := s.Match(pub); err != nil {
		return err
	} else if found != nil {
		return errors.New("key already present")
	}
	eol := "\n"
	if bytes.Contains(s.data, []byte("\r\n")) {
		eol = "\r\n"
	}
	next := bytes.Clone(s.data)
	if len(next) > 0 && next[len(next)-1] != '\n' {
		next = append(next, eol...)
	}
	next = append(next, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))...)
	return s.commit(append(next, eol...))
}

// Remove matches the exact previewed line even if several entries use the
// same public key with different restrictions.
func (s *Snapshot) Remove(selection Entry) error {
	entries, _ := s.Entries()
	for _, e := range entries {
		if e == selection {
			return s.commit(append(bytes.Clone(s.data[:e.start]), s.data[e.end:]...))
		}
	}
	return errors.New("select a listed authorized key")
}

package verify

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	errNewSession = errors.New("repository check needs a fresh SSH session")
	repository    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)
	greeting      = regexp.MustCompile(`^Hi ([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)! You've successfully authenticated, but GitHub does not provide shell access\.$`)
	firstRef      = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64}) (?:HEAD|refs/[^\x00\n]+|capabilities\^\{\})[\x00\n]`)
)

// Only a literal repo path can enter the fixed remote read command.
func validRepo(name string) bool {
	owner, repo, _ := strings.Cut(name, "/")
	return repository.MatchString(name) && !strings.HasSuffix(owner, "-") && repo != "." && repo != ".."
}

// Session writers must keep draining the channel for exit status, but
// neither a long greeting nor a large ref advertisement needs to be saved.
type prefix []byte

func (p *prefix) Write(data []byte) (int, error) {
	*p = append(*p, data[:min(len(data), 4096-len(*p))]...)
	return len(data), nil
}

// GitHub's no-shell greeting identifies the account or repository that
// owns the public key. The documented success exit code is one.
func (t Target) identity(client *ssh.Client) Result {
	unknown := Result{"unverified", "GitHub did not return a recognizable SSH identity."}
	session, err := client.NewSession()
	if err != nil {
		return unknown
	}
	defer session.Close()
	var out, diagnostic prefix
	session.Stdout, session.Stderr = &out, &diagnostic
	if err := session.Shell(); err != nil {
		return unknown
	}
	var exit *ssh.ExitError
	if !errors.As(session.Wait(), &exit) || exit.ExitStatus() != 1 {
		return unknown
	}
	want := t.User
	if t.Purpose == "github" {
		want = t.Repository
	}
	for _, line := range []string{string(diagnostic), string(out)} {
		if match := greeting.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			if !strings.EqualFold(match[1], want) {
				return Result{"mismatch", "GitHub associated this key with a different account or repository."}
			}
			return Result{"verified", "GitHub identity verified."}
		}
	}
	return unknown
}

// Use the equivalent of Git's ref discovery over the authenticated SSH
// channel. Send a flush instead of asking for objects. A fresh connection
// is allowed only if GitHub closes the session after its greeting.
func (t Target) github(client *ssh.Client, repoOnly bool) (Result, error) {
	if !repoOnly {
		identity := t.identity(client)
		if identity.Status != "verified" || t.Repository == "" {
			return identity, nil
		}
	}
	unavailable := Result{"unverified", "GitHub identity matched. Repository access could not be confirmed."}
	session, err := client.NewSession()
	if err != nil {
		if !repoOnly {
			return Result{}, errNewSession
		}
		return unavailable, nil
	}
	defer session.Close()
	var advertisement prefix
	session.Stdout = &advertisement
	session.Stdin = strings.NewReader("0000")
	if err := session.Run("git-upload-pack '" + t.Repository + ".git'"); err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			return Result{"denied", "GitHub identity matched. Check repository access, its name and any required SSO authorization."}, nil
		}
		return unavailable, nil
	}
	if !advertised(advertisement) {
		return unavailable, nil
	}
	return Result{"verified", "GitHub identity and repository read access verified."}, nil
}

// Accept protocol v0's first reference or a flush from an empty repository.
func advertised(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	size, err := strconv.ParseUint(string(data[:4]), 16, 16)
	if err != nil || size == 0 {
		return string(data) == "0000"
	}
	return size >= 49 && firstRef.Match(data[4:min(len(data), int(size))])
}

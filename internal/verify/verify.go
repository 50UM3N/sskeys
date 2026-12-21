// Package verify tests one SSH identity without shelling out, loading SSH
// configuration, forwarding an agent or offering another login method.
package verify

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/50UM3N/sskeys/internal/sshconfig"
	"golang.org/x/crypto/ssh"
)

// Target names a server or a GitHub identity. For a GitHub account, User
// is the expected GitHub login and Repository optionally tests read access.
type Target struct {
	Host, User, Purpose, Repository string
	Port                            int
	Signer                          ssh.Signer
}

// Request takes jump hosts in connection order. A nil Confirm forbids prompts
// and changes to known_hosts, including when refreshing a previous result.
type Request struct {
	Context context.Context
	Target  Target
	Jumps   []Target
	SSHDir  string
	Confirm func(host, fingerprint string) bool
}

// Result contains only fixed messages. Never relay remote output to the
// terminal, the local inventory or Box.
type Result struct {
	Status, Message string
}

const timeout = 10 * time.Second

var (
	errDenied = errors.New("key authentication did not complete")
	errUnused = errors.New("server did not require proof of the key")
)

// Check closes the whole route before asking about a new server. A new
// handshake must match the saved fingerprint before authentication starts.
func Check(r Request) Result {
	if r.Context == nil {
		r.Context = context.Background()
	}
	if r.Target.Purpose == "github-account" && r.Target.Host == "" && r.Target.Port == 0 {
		r.Target.Host, r.Target.Port = "github.com", 22
	}
	if !r.Target.valid() || len(r.Jumps) > 8 {
		return Result{"unverified", "Check the destination, identity and jump chain."}
	}
	for _, jump := range r.Jumps {
		if jump.Purpose != "server" || !jump.valid() {
			return Result{"unverified", "Check the jump host and its key."}
		}
	}
	for attempt := 0; attempt <= len(r.Jumps)+1; attempt++ {
		result, err := r.probe(false)
		if errors.Is(err, errNewSession) {
			result, err = r.probe(true)
		}
		if r.Context.Err() != nil {
			return Result{"unverified", "Verification cancelled."}
		}
		var unknown *newHost
		if !errors.As(err, &unknown) {
			return result
		}
		if r.Confirm == nil || (!unknown.github && !r.Confirm(unknown.address, ssh.FingerprintSHA256(unknown.key))) {
			return Result{"unverified", "Confirm the host fingerprint before connecting."}
		}
		if err := unknown.remember(r.SSHDir); err != nil {
			return Result{"unverified", "Could not safely update known_hosts. Check the file and try again."}
		}
	}
	return Result{"unverified", "Host identity could not be confirmed."}
}

func (t Target) valid() bool {
	if t.Signer == nil || sshconfig.CheckHostName(t.Host) != nil || sshconfig.CheckPort(t.Port) != nil || sshconfig.CheckUser(t.User) != nil {
		return false
	}
	if t.Purpose == "server" {
		return t.Repository == ""
	}
	if t.Host != "github.com" || t.Port != 22 {
		return false
	}
	return (t.Purpose == "github" && t.User == "git" && validRepo(t.Repository)) ||
		(t.Purpose == "github-account" && sshconfig.GitHubUser(t.User) && (t.Repository == "" || validRepo(t.Repository)))
}

func (t Target) address() string {
	return net.JoinHostPort(strings.ToLower(t.Host), strconv.Itoa(t.Port))
}

// A deadline on the outer socket bounds all nested SSH channels, including
// DNS/dial by the jump host, handshake, authentication and GitHub responses.
func (r Request) probe(repoOnly bool) (Result, error) {
	trusted, err := hostKeys(r.SSHDir)
	if err != nil {
		return Result{"unverified", "Check the permissions and format of ~/.ssh/known_hosts."}, nil
	}
	route := append(slices.Clone(r.Jumps), r.Target)
	dialer := net.Dialer{Deadline: time.Now().Add(timeout)}
	wire, err := dialer.DialContext(r.Context, "tcp", route[0].address())
	if err != nil {
		return failure(err, len(r.Jumps) != 0), nil
	}
	defer wire.Close()
	stop := context.AfterFunc(r.Context, func() { wire.Close() })
	defer stop()
	if err := wire.SetDeadline(dialer.Deadline); err != nil {
		return failure(err, false), nil
	}
	var client *ssh.Client
	for i, hop := range route {
		conn := wire
		if client != nil {
			conn, err = client.Dial("tcp", hop.address())
			if err != nil {
				return failure(err, i < len(r.Jumps)), nil
			}
		}
		client, err = hop.authenticate(conn, trusted, r.Confirm != nil)
		if err != nil {
			return failure(err, i < len(r.Jumps)), err
		}
	}
	if r.Target.Purpose == "server" {
		return Result{"verified", "Server identity and SSH authentication verified."}, nil
	}
	return r.Target.github(client, repoOnly)
}

func failure(err error, jump bool) Result {
	if errors.Is(err, errHostChanged) {
		if jump {
			return Result{"host-changed", "The jump host fingerprint changed or was revoked. Verify it with the administrator."}
		}
		return Result{"host-changed", "Host key changed or was revoked. Verify the fingerprint with the administrator."}
	}
	if jump {
		return Result{"unverified", "Could not connect through the jump host. Verify its identity and access first."}
	}
	if errors.Is(err, errUnused) {
		return Result{"unverified", "The server allowed access without testing this key."}
	}
	if errors.Is(err, errDenied) {
		return Result{"denied", "Key authentication did not complete. Check the login, public key and access requirements."}
	}
	return Result{"unreachable", "SSH connection failed. Check the address, port, network and VPN."}
}

// A successful connection alone is insufficient. Servers can permit the
// initial SSH 'none' request, so require a signature by the selected key.
type proof struct {
	ssh.Signer
	signed bool
}

func (p *proof) SignWithAlgorithm(random io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var sig *ssh.Signature
	var err error
	if !slices.Contains(ssh.SupportedAlgorithms().PublicKeyAuths, algorithm) {
		return nil, errDenied
	}
	if s, ok := p.Signer.(ssh.AlgorithmSigner); ok {
		sig, err = s.SignWithAlgorithm(random, data, algorithm)
	} else if algorithm == p.PublicKey().Type() {
		sig, err = p.Sign(random, data)
	} else {
		return nil, errDenied
	}
	p.signed = err == nil
	return sig, err
}

func (t Target) authenticate(conn net.Conn, trusted ssh.HostKeyCallback, interactive bool) (*ssh.Client, error) {
	user := t.User
	if t.Purpose != "server" {
		user = "git"
	}
	key := &proof{Signer: t.Signer}
	safe := ssh.SupportedAlgorithms()
	cfg := &ssh.ClientConfig{
		User:              user,
		Config:            ssh.Config{KeyExchanges: safe.KeyExchanges, Ciphers: safe.Ciphers, MACs: safe.MACs},
		HostKeyAlgorithms: t.preferredKeys(trusted, safe.HostKeys),
		HostKeyCallback:   checkHost(trusted, interactive),
		AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			if !slices.Contains(ctx.AllowedMethods, "publickey") || slices.Contains(ctx.TriedMethods, "publickey") || len(ctx.PartialSuccessMethods) > 0 {
				return nil, errDenied
			}
			return ssh.PublicKeys(key), nil
		},
	}
	c, channels, requests, err := ssh.NewClientConn(conn, t.address(), cfg)
	if err != nil {
		return nil, err
	}
	if !key.signed {
		c.Close()
		return nil, errUnused
	}
	return ssh.NewClient(c, channels, requests), nil
}

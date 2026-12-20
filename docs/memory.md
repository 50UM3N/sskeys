# Session log

## 2026-12-20 — V1 implementation (AI)

- Implemented local Ed25519 key generation, server and GitHub alias management, optional WireGuard UI, install, version check and release tooling. The public release target is `50UM3N/sskeys`.
- Used a temporary Go 1.27.5 SDK after verifying its published SHA-256. Ran `go mod init github.com/50UM3N/sskeys`, `go mod edit -go=1.26.0`, `go get golang.org/x/crypto/ssh golang.org/x/sys/windows golang.org/x/term` and `go mod tidy`. The local module pins the three Go dependencies in go.mod and go.sum.
- Verified formatting, `go mod verify`, `go vet ./...` and `go test ./...`. Go test on the shipped tree compiles packages. Additional checks ran in temporary copies and user profiles. Built with `CGO_ENABLED=0` and `go build -trimpath -buildvcs=false -ldflags "-s -w"` for Windows, Linux and macOS on amd64 and arm64.
- Ran the CLI under Windows x64 and Ubuntu x64 in WSL. Verified menu skip, encrypted and unencrypted generation, OpenSSH compatibility with `ssh-keygen` and `ssh -G`, conflict rollback, update, sync, archive, local installation, permissions, VPN profile import without connecting, and script hook rejection. A Linux pseudo-terminal exercised hidden passphrases and CRLF profile paste.
- Temporary checks covered the SSH config writer, profile parsing, public key derivation against WireGuard, stale handshakes, version comparison, a simulated GitHub release API, simulated Git URL checks and both bootstrap scripts with mock downloads including checksum failures. ShellCheck passed.
- Follow-ups include a live temporary peer, native macOS and ARM64 sessions, GitHub Actions execution and release downloads. No live server login, remote key registration, tunnel change or public release was performed.

# Architecture

```mermaid
flowchart TD
    CLI[main.go and input.go] --> Menu[manage.go]
    Menu --> Keys[keys.go and local inventory]
    Keys --> SSH[internal/sshconfig]
    Keys --> Files[internal/private]
    SSH --> Files
    Menu --> Git[github.go and optional local Git]
    CLI --> Panel[connection.go]
    Panel --> Files
    Panel --> VPN[internal/vpn and WireGuard tools]
    CLI --> Release[distribution.go]
    Release -->|check-update| GH[Public GitHub release metadata]
```

The Go module builds a single executable. The program resolves its home directory with `os.UserHomeDir`. The shell and PowerShell launchers use `SSKEYS_VERSION` to select a release. No daemon, listener, database or background updater is required.

For `sskeys server`, the program collects and validates login settings, locks the local state, re-reads it and generates a new Ed25519 pair with the Go standard library. The [SSH package](https://pkg.go.dev/golang.org/x/crypto/ssh) produces OpenSSH files. The program saves the metadata and renders the active aliases. See [file semantics](design.md).

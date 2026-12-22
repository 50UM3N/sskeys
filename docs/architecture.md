# Architecture

```mermaid
flowchart TD
    CLI[main.go and input.go] --> Menu[menu.go, navigator.go and display.go]
    Menu --> Status[status.go]
    Status --> Keys[keys.go and local inventory]
    Status --> SSH[internal/sshconfig]
    Status --> VPN[internal/vpn and WireGuard tools]
    Menu --> Discover[discovery.go and internal/discovery]
    Discover --> Keys
    Menu --> Preferences[preferences.go]
    Preferences --> Keys
    Menu --> Authorize[authorize.go]
    Authorize -->|Public key and optional registration| Client
    Authorize --> Server[internal/authorized]
    Server --> Files
    Menu --> Manage[manage.go]
    Manage --> Keys
    Menu --> Setup[destinations.go and import.go]
    Setup --> Checks[checks.go and check_history.go]
    Checks --> Verify[internal/verify]
    Verify -->|One selected key| Target[SSH server or GitHub]
    Checks -->|Approved preview| Sync
    Setup --> Identity[internal/identity]
    Backup --> Identity
    Client --> Identity
    Manage -->|export| Public[Public JSON on stdout]
    Manage --> Recovery[recovery.go]
    Recovery --> Backup[internal/backup]
    Recovery --> Keys
    Recovery --> Files
    Keys --> SSH
    Keys --> Files[internal/private]
    SSH --> Files
    Manage --> Git[github.go and optional local Git]
    Menu --> Panel[connection.go]
    Menu --> Sync[box.go and box_sync.go]
    Sync --> Pair[box_files.go and local inventory]
    Sync --> Move[box_migrate.go]
    Pair --> Files
    Sync --> Trust[box_trust.go and box_status.go]
    Trust --> Access[box_access.go and box_approval.go]
    Access --> Store[OS credential store]
    Access --> Client[internal/box]
    Client --> Versions[internal/release]
    Move --> Client
    Client -->|Verified HTTPS| Box[Box SSH catalog and vault]
    Panel --> Files
    Panel -->|Confirmed installation| Tools[Native package manager or Windows Installer]
    Panel --> VPN
    VPN --> Session[Foreground Unix helper or manual Windows service]
    CLI --> Release[distribution.go]
    Release --> Versions
    Release -->|check-update| GH[Public GitHub release metadata]
```

The Go module builds a single executable. The program resolves its home directory with `os.UserHomeDir`. The shell and PowerShell launchers use `SSKEYS_VERSION` to select a release. No daemon, listener, database or background updater is required.

`internal/release` compares numeric version components. Discovery and session refresh use only the chosen Box. `internal/box/compatibility.go` validates the advertised API, the server's accepted CLI range and every required route. Migration checks both origins separately. GitHub requests come from explicit checks or the opted-in Windows installer update flow.

`sskeys authorize` manages the current account's incoming SSH access. `authorize.go` handles source selection, fingerprint review and independent confirmation of optional destination registration. `internal/box/public.go` validates the public picker and binds registration to a fingerprint and revision. `internal/authorized` parses existing lines and checks the directory, file identity and original bytes again before replacing the file under the application lock. Pasting, listing and removing entries work offline.

For `sskeys server`, the program collects and validates login settings, locks the local state, re-reads it and generates a new Ed25519 pair with the Go standard library. The [SSH package](https://pkg.go.dev/golang.org/x/crypto/ssh) produces OpenSSH files. The program saves the metadata and renders the active aliases. See [file semantics](design.md).

The menu and `sskeys status` share `overview`. It reads the inventory and checks the managed OpenSSH block with `sshconfig.Current`. Its optional `vpn.StatusQuiet` request never prompts for elevation. A failed VPN check leaves local actions available. Per-key file checks run when listing or choosing keys and in the detailed status report.

`app.execute` spans all menu actions. A connection started with **7 → C** returns a `vpn.Session` to the app. Its status and close functions stay with the process. Direct commands hold a new session open at a final prompt. Only a successful start grants ownership for automatic teardown.

```mermaid
flowchart TD
    Start[Menu opens] --> Probe{Box reachable on current route?}
    Probe -->|Yes| L[Keep current connection]
    Probe -->|Network error or no Box configured| A[Review saved profile]
    A --> Routes{Overlapping routes or duplicate?}
    Routes -->|Yes or inspection unavailable| L
    Routes -->|No| B{Connect confirmed?}
    B -->|No| L
    B -->|Yes| C{Tools ready?}
    C -->|No| D{Approve installer?}
    D -->|No| L
    D -->|Yes| E[Install and recheck]
    E -->|Unavailable| L
    C -->|Yes| F[Recheck profile, route table and existing tunnel]
    E -->|Ready| F
    F -->|Already in use| L
    F -->|Started| G[Wait for handshake]
    G -->|Connected| H[Menu or foreground wait]
    H -->|Quit or disconnect| I[Close owned session]
    G -->|Failure| I
```

Direct commands bypass menu selection. Both paths resolve an active alias through `withKey`. The `export` path uses `publicLine` and emits a dedicated JSON shape, with no need for a remote service or access token.

The optional Box client reads a fixed discovery URL, validates the offered operations and signs in to one origin. Each installation has a dedicated signing key for that server. The approval loop shares one input reader with the menus. The app token can be remembered in the system credential store after consent. If that fails, `token_store.go` offers a separate encrypted store. Only the process holds the bearer session and decrypted vault key. The client closes at sign-out, a server switch, VPN disconnect or CLI exit. Only a confirmed transfer can change the inventory. `box_sync.go` matches public fingerprints and compares the last shared state. `box_files.go` verifies local and recovered identities and rolls back files if a write fails. A replacement server uses a second temporary client in `box_migrate.go`.

The recovery commands use the same public fields as export. `recovery.go` unlocks the local OpenSSH file on backup and validates destination details on restore. `internal/backup` owns the file format and cryptographic operations. Restore re-reads the inventory under the file lock and uses the same exclusive `saveKey` and rollback path as key creation.

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant File
    participant Local as Local inventory
    User->>CLI: restore FILE
    File->>CLI: Signed envelope
    CLI->>CLI: Check signature and destination
    CLI->>User: Alias, target and fingerprint
    User->>CLI: Confirm and unlock
    CLI->>CLI: Decrypt material and match public key
    User->>CLI: New local SSH passphrase
    CLI->>Local: Reserve files and commit
```

## Existing SSH setups

`internal/discovery` parses a bounded directory without invoking OpenSSH. The picker separates candidate paths, aliases and private key validation. `discovery_import.go` rechecks the inventory under lock and reuses a matching fingerprint. Unresolved host details stay in a separate local list. `identity_targets.go` projects each alias for verification, commands and public export. `preferences.go` controls local behavior. `box_choices.go` narrows transfers and tracks check acknowledgements per alias. Only a change to managed SSH settings triggers an OpenSSH rewrite during an inventory commit.

## Route inspection and installation

`network.go` separates the Box HTTPS probe, OS route selection and ownership of `vpn.Session`. IP Helper, Linux netlink and Darwin routing messages supply route prefixes. The route to Box is best effort. `vpn.Start` checks conflicts again after tools are installed. A session created elsewhere cannot become owned by discovery.

The installer registers its fixed per-user directory, version and update preference under `HKCU\Software\sskeys\Installer`. The CLI validates those values against its own executable. Automatic checks run on interactive menu entry. `internal/release` reads the fixed repository’s latest release and verifies the architecture, byte count and SHA-256. The CLI rechecks the staged file and starts setup only after ordinary shutdown. The installer waits for that process to exit and preserves the current PATH and preferences during an update.

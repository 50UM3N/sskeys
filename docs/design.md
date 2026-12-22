# File and tunnel behavior

Inventory schema 2 reads existing schema 1 files and records an array named `keys`. Each entry has an alias, purpose, host, user, port, optional jump alias, repository and requested access where applicable, identity filename, public fingerprint, creation time and optional archive flag. A GitHub record for `example/project` targets `git@github.com` on port 22. Its SSH alias determines the repository URL.

One fingerprint owns one pair of files and zero to 65 equal destinations. For compatibility, the on-disk and sync formats put the first destination in legacy fields when present. A standalone key uses its local alias. The order grants no default routing or verification rights. Schema 2 is written on the next inventory change. Sync policy, external alias ownership and SSH defaults are device settings. The shared record includes the full ordered destination list. An empty list is explicit. An absent list fails validation. Each verification report names its destination alias, and each local checkpoint includes the checked target and timestamp.

Creation reserves both key paths exclusively. A per-user file lock serializes changes. The inventory and SSH config are each staged and replaced independently. An SSH write error triggers restoration of the previous inventory and cleanup of the new pair. A process interruption between writes can leave an unindexed pair or stale aliases. Check the files before using `sskeys sync` to regenerate aliases. Sync never contacts a remote host.

The VPN panel inspects active routes and checks the named tunnel against its local and peer public identities. External tunnels remain independently managed. A successful handshake within three minutes counts as recent. After a connection request the CLI polls for up to twelve seconds. The profile gets [PersistentKeepalive](https://www.wireguard.com/quickstart/#nat-and-firewall-traversal-persistence) of 25 seconds when omitted. Explicit values, including zero, are preserved. An idle peer with keepalive disabled may need traffic before the first handshake.

The panel lists missing tools and offers installation during Connect. The input loop repeats a paste only on a parsing error. An installer failure returns to the saved profile. Before starting, `vpn.Start` re-reads the canonical file and compares it with the preview the operator approved.

On Linux and macOS, `internal/vpn/session.sh` is embedded in the executable. One privileged helper reads the canonical profile up to an `END` line into a mode 0600 temporary file. The parent keeps the pipe open and requests handshake timestamps. End of input triggers `wg-quick down` and removes the temporary file. The helper verifies the interface, both public keys and, when available, the Linux interface index or macOS [utun name mapping](https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/darwin.bash). Cleanup works after the sudo authorization cache expires.

Windows creates a manual-start [WireGuard tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md). The process holds the service handle through shutdown and uses it to stop and delete that instance. Existing services block a new start. Explicit disconnect can also remove a matching service from an older release.

## Box protocol and synchronization

The HTTPS catalog at `GET /api/sskeys/catalog` advertises schema version 2. Its `compatibility` object names `apiVersion`, `minCliVersion` and `maxCliVersionExclusive`. The v2.5 CLI accepts API versions from v2.3.2 inclusive to v2.4.0 exclusive. API v2.3.2 accepts CLI versions from v2.3.0 inclusive to v2.6.0 exclusive. Each component is canonical decimal with at most nine digits. The CLI's optional `-dev` suffix uses the base version for comparison. The client checks the exact challenge, exchange, session, logout, list, read, save, report, publicKeys and authorize methods and paths before sending credentials. A saved CA applies only to the chosen connection.

Each request carries `X-SSKeys-Version`. The same value appears in the signed exchange. Box returns `X-SSKeys-API-Version` and gives the update direction in `X-SSKeys-Update` on HTTP 426. The CLI checks discovery again before reusing an active session and after transfer confirmation. A mismatch clears the in-memory session, preserves the credential-store entry and stops further work. After an interrupted write, compare before retrying.

- `POST /api/sskeys/challenge` issues a single-use nonce. Each exchange proves possession of the installation's per-origin Ed25519 key. Sign LF-separated UTF-8 fields in order — protocol (`sskeys-v2.1`), nonce, app token, public key, display name, platform, architecture, version, action and request UUID or `-`. Key and signature use unpadded base64url. The server independently observes the source IP.
- Initial approval or explicit replacement uses a short-lived, owner-bound URL on the verified server. Poll with a fresh signed exchange. Display the public-key fingerprint and code in both places. Approval retires the previous device before issuing its replacement. A cancelled, denied or expired request grants no access.
- The ready response includes a scoped session, account ID, grant ID and deadlines. For private operations an app-token wrapper unlocks the existing vault key. Metadata and public-only sessions have no vault key. Renew on demand with a fresh device proof at the absolute deadline. An unexpected rejection requires reconnecting. Never replay a failed write.

- The account wrapper uses a random 16-byte salt, PBKDF2-HMAC-SHA256 with 600000 iterations and a 32-byte result to protect a random 32-byte key. AES-256-GCM authenticates the UTF-8 string `sskeys-v2:wrap:` followed by the account id.
- The vault key encrypts UTF-8 JSON containing the original OpenSSH file in `privateKey`, the SSH `passphrase` (empty if unprotected) and RFC3339 `createdAt`. The authenticated data is `sskeys-v2:secret:` followed by the public SHA-256 fingerprint. Both layers use fresh 12-byte nonces, appended 16-byte tags and standard padded base64.
- The SSH identity signs the authenticated data string, encoded nonce and encoded ciphertext separated by LF. The CLI verifies the signature, unlocks the file and matches its public identity. Public destination settings can change independently and need review.
- `~/.sskeys/box.json` keeps the selected server, CA path, login, account id, grant id, optional credential-store reference, offline preference, last transfer time and per-fingerprint marks. A mark combines the public record id, metadata digest, local file digest and the account's remote vault entry id. A write requires the exact Box revision previewed by the operator. Version zero creates a new identity.

```mermaid
flowchart TD
    A[Compare by fingerprint] --> B{Changed since last agreement?}
    B -->|Local only| C[Offer upload]
    B -->|Box only| D[Offer restore]
    B -->|Both or no common state| E[Choose Local, Box or Skip]
    B -->|Neither| F[Leave unchanged]
    C --> G[Confirm preview]
    D --> G
    E --> G
    G --> H[Check revision and identity]
    H --> I[Record completed changes]
```

An upload-only or restore-only operation asks before reversing direction. For example, an offline edit to a destination already edited on another machine requires a choice. Restores process managed jump hosts before keys that reference them. A renamed jump alias needs confirmation before use. Moves open the signed material in the source session, encrypt under the destination session and compare a readback. A move never deletes the source.

## Menu and status

The action table in `menu.go` supplies shortcuts and command names. The grid uses three columns from 80 characters, two from 54 and one on smaller screens. Interactive terminals with room for the command grid support arrow keys. Plain output keeps the same shortcuts. The inventory uses a table only when all columns fit. For long aliases and destinations, it switches to one record per block so the entire target remains visible. Redirected output, `TERM=dumb` and nonempty `NO_COLOR` disable ANSI styling.

Terminal prompts retry an invalid field using the same validation as the stored inventory. Piped commands stop on invalid input. At a regular terminal prompt `:back` cancels the action. Hidden input treats those characters as data. Ctrl+C cancels a hidden prompt and restores terminal settings.

The managed OpenSSH comparison uses the same `readConfig` and `render` as a write. For example, changing the port in the generated block causes `sskeys status` to report `Out of sync` until a sync or another alias write. The check does not evaluate the user's SSH config.

## Verification and interoperability

`github-account` stores the expected login in `user`. Its OpenSSH alias always connects as `git@github.com` on port 22. The optional device-local `defaultGitHub` flag adds `github.com` to the same Host line. Neither the flag nor the check log participates in portable metadata. A `local` record creates no Host line. Legacy `server` and `github` records retain their original hashes.

The catalog must include `POST /api/sskeys/keys/{id}/verification`. The list call uses `?extended=1`. The preview separates a report from a vault write. A report contains `version`, `fingerprint`, `destinationAlias`, `status` and UTC `checkedAt`. The receiving server derives the approved device and login. Newer remote checks or changed versions require another check. Reports neither change the key version nor trigger a new private upload. A failed report cannot undo a saved key.

`checks.json` keeps up to 20 local outcomes per fingerprint. A digest binds each result to the target and to every managed jump in the route. The latest eligible check is sent once per Box sync mark. Startup uses a four-second context across expired checks. A manual probe allows ten seconds per connection attempt, with a fresh handshake after a first-use decision. An optional account repository test has a narrower scope than the account record and stays out of its history.

The vault and independent recovery signatures use the same algorithm selection, with the original message and field order for each format. The Box device proof remains Ed25519 regardless of the managed key type.

## Public export

`sskeys export ALIAS` writes one newline-terminated JSON object to standard output. Every record includes `alias`, `purpose` and `publicKey`. The latter is a single OpenSSH public line with a regenerated `sskeys-ALIAS` comment.

| Purpose | Additional fields | Example |
| --- | --- | --- |
| `github-account` | `user` | `example-dev` |
| `local` | None | Unassigned key |
| `server` | `host`, `user`, `port`, optional `proxyJump` | `staging.example.org`, `deploy`, `22`, `bastion` |
| `github` | `repository`, `writeAccessRequested` | `example/project`, `false` |

For deploy keys the write flag is explicit even when false. A missing jump alias is omitted. The receiving inventory can derive the SHA-256 fingerprint from the OpenSSH public blob and compare it to the fingerprint from `sskeys show ALIAS`. An archived or unknown alias, invalid inventory or mismatched public key fails before emitting JSON.

## Encrypted recovery file

`sskeys backup staging staging.sskeys.json` creates one UTF-8 JSON object. The v1 reader accepts up to 16 KiB and compares the whitespace-compacted input to the canonical encoding. Preserve the order below. Duplicate, unrecognised, null or empty optional fields are invalid.

| Field in order | Value |
| --- | --- |
| `format` | `sskeys-backup-v1` |
| `key` | `alias`, `purpose`, `publicKey`, followed by the applicable fields from the public export table in that order. The public line has no comment. |
| `salt` | 16 random bytes |
| `nonce` | 12 random bytes |
| `ciphertext` | Encrypted Ed25519 seed (32 bytes) or PKCS#8 DER for RSA and ECDSA, followed by a 16-byte GCM tag. Maximum 8192 bytes total. |
| `signature` | Ed25519 (64 bytes), RSA PKCS#1 v1.5 with SHA-256, or ECDSA with SHA-256 and fixed-width IEEE P1363 r and s |

Binary fields use standard padded base64. [scrypt.Key](https://pkg.go.dev/golang.org/x/crypto/scrypt#Key) derives 32 bytes from the recovery passphrase and salt with `N=131072`, `r=8`, `p=1`. [AES-256-GCM](https://pkg.go.dev/crypto/cipher#NewGCM) uses the UTF-8 format string as associated data.

The identity signature covers the UTF-8 format string, compact JSON of `key`, and the base64 values of `salt`, `nonce` and `ciphertext`, in that order, joined by LF with no final LF. For example, a JavaScript verifier can reconstruct the message with `[format, JSON.stringify(key), salt, nonce, ciphertext].join("\n")` after rebuilding the ordered key fields.

The restore command verifies the signature, checks both the signed alias and any new alias, and asks the operator to confirm the fingerprint and destination. It derives the public key from the decrypted key and compares it to the signer before creating the new encrypted OpenSSH file. The inventory's creation time is the time of restoration on that machine.

## Authorizing the current server

A public-only or full session can read `GET /api/sskeys/public-keys`. Each choice has an ID, version, display name, public key and matching fingerprint. Reject invalid entries or repeated IDs and fingerprints. Re-read the session and selection before a confirmed local addition and before an optional `POST /api/sskeys/keys/{id}/destinations`. The request carries only the original version and fingerprint plus the reviewed server alias, host, user and port. A conflict requires review. A local install survives a failed registration. A later sync on the connecting computer includes the destinations in its preview.

`internal/authorized` recognizes entries by key fingerprint and line number. It refuses to add another copy when a restricted entry already contains the key. An added line contains only the algorithm and public blob. Removal matches the reviewed line exactly. Both paths preserve other lines, including unknown settings, and recheck the file before a private replacement. The file size limit is 4 MiB.

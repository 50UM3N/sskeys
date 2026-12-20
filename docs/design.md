# File and tunnel behavior

Inventory schema 1 records an array named `keys`. Each entry has an alias, purpose, host, user, port, optional jump alias, repository and requested access where applicable, identity filename, public fingerprint, creation time and optional archive flag. A GitHub record for `example/project` targets `git@github.com` on port 22. Its SSH alias determines the repository URL.

Creation reserves both key paths exclusively. A per-user file lock serializes changes. The inventory and SSH config are each staged and replaced independently. An SSH write error triggers restoration of the previous inventory and cleanup of the new pair. A process interruption between writes can leave an unindexed pair or stale aliases. Check the files before using `sskeys sync` to regenerate aliases. Sync never contacts a remote host.

The VPN panel checks only the named tunnel and verifies the local and peer public identities. A successful handshake within three minutes counts as recent. After a connection request the CLI polls for up to twelve seconds. The profile gets [PersistentKeepalive](https://www.wireguard.com/quickstart/#nat-and-firewall-traversal-persistence) of 25 seconds when omitted. Explicit values, including zero, are preserved. An idle peer with keepalive disabled may need traffic before the first handshake.

The panel lists missing tools and offers installation during Connect. The input loop repeats a paste only on a parsing error. An installer failure returns to the saved profile. Before starting, `vpn.Start` re-reads the canonical file and compares it with the preview the operator approved.

On Linux and macOS, `internal/vpn/session.sh` is embedded in the executable. One privileged helper reads the canonical profile up to an `END` line into a mode 0600 temporary file. The parent keeps the pipe open and requests handshake timestamps. End of input triggers `wg-quick down` and removes the temporary file. The helper verifies the interface, both public keys and, when available, the Linux interface index or macOS [utun name mapping](https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/darwin.bash). Cleanup works after the sudo authorization cache expires.

Windows creates a manual-start [WireGuard tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md). The process holds the service handle through shutdown and uses it to stop and delete that instance. Existing services block a new start. Explicit disconnect can also remove a matching service from an older release.

## Menu and status

The action table in `menu.go` supplies shortcuts and command names. At widths below 56 columns, the key and tool menus stack. The inventory uses a table only when all columns fit. For long aliases and destinations, it switches to one record per block so the entire target remains visible. Redirected output, `TERM=dumb` and nonempty `NO_COLOR` disable ANSI styling.

Terminal prompts retry an invalid field using the same validation as the stored inventory. Piped commands stop on invalid input. At a regular terminal prompt `:back` cancels the action. Hidden input treats those characters as data. Ctrl+C cancels a hidden prompt and restores terminal settings.

The managed OpenSSH comparison uses the same `readConfig` and `render` as a write. For example, changing the port in the generated block causes `sskeys status` to report `Out of sync` until a sync or another alias write. The check does not evaluate the user's SSH config.

## Public export

`sskeys export ALIAS` writes one newline-terminated JSON object to standard output. Every record includes `alias`, `purpose` and `publicKey`. The latter is a single OpenSSH Ed25519 line with a regenerated `sskeys-ALIAS` comment.

| Purpose | Additional fields | Example |
| --- | --- | --- |
| `server` | `host`, `user`, `port`, optional `proxyJump` | `staging.example.org`, `deploy`, `22`, `bastion` |
| `github` | `repository`, `writeAccessRequested` | `example/project`, `false` |

The write flag is explicit even when false. A missing jump alias is omitted. The receiving inventory can derive the SHA-256 fingerprint from the OpenSSH public blob and compare it to the fingerprint from `sskeys show ALIAS`. An archived or unknown alias, invalid inventory or mismatched public key fails before emitting JSON.

## Encrypted recovery file

`sskeys backup staging staging.sskeys.json` creates one UTF-8 JSON object. The v1 reader accepts up to 4096 bytes and compares the whitespace-compacted input to the canonical encoding. Preserve the order below. Duplicate, unrecognised, null or empty optional fields are invalid.

| Field in order | Value |
| --- | --- |
| `format` | `sskeys-backup-v1` |
| `key` | `alias`, `purpose`, `publicKey`, followed by the applicable fields from the public export table in that order. The public line has no comment. |
| `salt` | 16 random bytes |
| `nonce` | 12 random bytes |
| `ciphertext` | 32 encrypted seed bytes and the 16-byte GCM tag |
| `signature` | 64 Ed25519 signature bytes |

Binary fields use standard padded base64. [scrypt.Key](https://pkg.go.dev/golang.org/x/crypto/scrypt#Key) derives 32 bytes from the recovery passphrase and salt with `N=131072`, `r=8`, `p=1`. [AES-256-GCM](https://pkg.go.dev/crypto/cipher#NewGCM) uses the UTF-8 format string as associated data.

The [Ed25519 signature](https://pkg.go.dev/crypto/ed25519#Verify) covers the UTF-8 format string, compact JSON of `key`, and the base64 values of `salt`, `nonce` and `ciphertext`, in that order, joined by LF with no final LF. For example, a JavaScript verifier can reconstruct the message with `[format, JSON.stringify(key), salt, nonce, ciphertext].join("\n")` after rebuilding the ordered key fields.

The restore command verifies the signature, checks both the signed alias and any new alias, and asks the operator to confirm the fingerprint and destination. It derives the public key from the decrypted seed and compares it to the signer before creating the new encrypted OpenSSH file. The inventory's creation time is the time of restoration on that machine.

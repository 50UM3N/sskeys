# File and tunnel behavior

Inventory schema 1 records an array named `keys`. Each entry has an alias, purpose, host, user, port, optional jump alias, repository and requested access where applicable, identity filename, public fingerprint, creation time and optional archive flag. A GitHub record for `example/project` targets `git@github.com` on port 22. Its SSH alias determines the repository URL.

Creation reserves both key paths exclusively. A per-user file lock serializes changes. The inventory and SSH config are each staged and replaced independently. An SSH write error triggers restoration of the previous inventory and cleanup of the new pair. A process interruption between writes can leave an unindexed pair or stale aliases. Check the files before using `sskeys sync` to regenerate aliases. Sync never contacts a remote host.

The VPN panel checks only the named tunnel and verifies the local and peer public identities. A successful handshake within three minutes counts as recent. After a connection request the CLI polls for up to twelve seconds. The profile gets [PersistentKeepalive](https://www.wireguard.com/quickstart/#nat-and-firewall-traversal-persistence) of 25 seconds when omitted. Explicit values, including zero, are preserved. An idle peer with keepalive disabled may need traffic before the first handshake.

Linux uses `wg-quick`, macOS uses its [utun name mapping](https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/darwin.bash), and Windows uses the [WireGuard tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md). Windows waits for service removal before allowing profile replacement.

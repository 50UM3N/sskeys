# Scope

An operator at a laptop or server needs a fresh SSH identity for a specific machine or repository. For example, `sskeys --local github` on a deployment host creates a key on that host. A laptop running the same command gets its own identity.

The operator chooses which public key to authorize at the destination. Local operations require no accounts, API address or network connection. The VPN panel manages one optional system tunnel. Windows users can opt into automatic update checks in setup or the installed menu. Portable copies check on request. Connecting to Box always checks compatibility. An unsupported pairing must name the side to update and stop before sign-in or transfer.

On a supported machine the operator can install missing WireGuard tools, connect with a saved profile and check the handshake from one menu. For example, **7 → C** offers setup when needed. Exiting releases the tunnel started in that session. A new session can reuse the saved profile.

The operator can check local file and configuration health without connecting to a server. For an external inventory, `sskeys export staging` prints one public key and its destination. The operator chooses where to copy it. The operator can test one identity, test all active destinations or refresh expired results on startup. An operator already logged into a server can authorize an existing public key for that account, list or remove specific entries and separately register an unverified destination. This flow works from an approved public-only Box session or by pasting a public key offline. The private key stays on the connecting device or in its vault. GitHub permissions remain under GitHub administration.

An operator moving to a new computer can create a signed, encrypted recovery file and restore the same identity with a new local passphrase. The recovery file holds one key. The operator chooses its storage location and retains the recovery passphrase separately. Existing local keys and aliases are preserved.

With a compatible Box account the operator can opt in to backing up the managed local inventory, including archived keys and SSH passphrases. A change on both sides presents a comparison before either side is updated. For example, **O → M** copies the user's encrypted SSH identities to a replacement server and checks each result. The local-only path remains available without a Box account.

For Box access, one app token belongs to one approved sskeys installation. A saved VPN profile can connect at startup. The operator verifies a custom CA, approves a matching device and code through a direct browser link, and decides whether to remember the token in the system credential store. Replacement requires another approval and automatically rotates the token. The home screen distinguishes transport, certificate, account and session state. A device with limited permissions sees the corresponding vault actions.

For development use `sskeys account` on a laptop. Use `sskeys github` for a single deployment repository. An existing server key must pass a live login test before import. A local-only key can be assigned later. Vault storage, installation confirmation and a device check are separate facts.

An operator moving an older SSH setup can choose which hosts and files to import, keep a shared private key once, attach missing keys later and control which identities reach Box. A server without a desktop credential service offers an encrypted local token after separate consent.

An operator can review and approve each external key path independently, keep an existing route to Box and see why a new tunnel is blocked. Native Windows setup adds the CLI to the current user’s PATH and keeps keys and settings during upgrades and removal.

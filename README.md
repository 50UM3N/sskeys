# sskeys

Create and manage SSH keys for servers and GitHub repositories on this machine. The menu opens directly on your local keys, managed SSH aliases and optional WireGuard connection. Version 2 can also back up and restore managed keys with a compatible Box server.

```text
sskeys                                 Open the menu
sskeys status                          Check keys, OpenSSH settings and the tunnel
sskeys --local server                  Create a server login key without the VPN panel
sskeys --local github                  Create a repository deploy key without the VPN panel
sskeys list                            See local keys and their purposes
sskeys show staging                    Print the public key and setup instructions
sskeys export staging                  Print a public JSON record for an inventory
sskeys backup staging key.sskeys.json  Write one encrypted recovery file
sskeys restore key.sskeys.json         Recover a key on a new machine
```

The CLI runs as one binary on Windows, macOS and Linux, on x86-64 and ARM64. Generating keys requires no additional tools. Use OpenSSH to log in and Git with SSH for checkouts. Only the VPN actions require WireGuard.

## Using the menu

Type a shortcut or command name and press Enter. For example, `4` or `show` opens the active key list. Select a key by alias or by row, such as `#2`. Enter with no selection takes you back. At an ordinary terminal prompt, `:back` cancels the form. For a hidden passphrase or VPN paste, use Ctrl+C.

Press Enter at the main menu to refresh, `?` for commands, or `0` to quit. Use `sskeys --local` to skip the automatic tunnel check. The menu adapts to narrow terminals. Set `NO_COLOR=1` to disable colors.

Run `sskeys status` for a read-only report. For example, after adding two keys you might see

```text
  Local keys   2 active   0 archived
  OpenSSH      Managed aliases in sync
  WireGuard    Disconnected   Profile saved
```

The list below the summary checks for a private file and compares the public fingerprint to the inventory. The destination grants access separately. `sskeys --local status` skips WireGuard and Box.

## Using Box

The local inventory works without a server. If you already have v1 keys, keep the same user profile. Nothing uploads on startup.

1. If your server requires a VPN, connect through **7** first. Keep the menu open.
2. Choose **O → C**. Enter the server IP and optional HTTPS port (default 443). Use a verified CA file if prompted. Enter your Box login and password after certificate and catalog verification.
3. Choose **P** to back up all managed keys. Review the destinations and archived entries. Approving sends the public settings and an encrypted copy of each private key with its SSH passphrase. Unlock previously protected keys when prompted. A failure on one key leaves successful transfers in place.
4. After an interactive create, edit, archive or file restore, you can decline the upload and compare later. **O → F** remembers offline mode. Use `--local` to suppress Box for a single invocation.
5. Use **G** on a new computer to restore your account's keys. Verify fingerprints and destinations. The CLI recreates the original OpenSSH files and rebuilds only its managed SSH configuration. Existing file paths and conflicting aliases have additional checks.

| Command | Behavior |
| --- | --- |
| `sskeys box` | Open the Box menu. |
| `sskeys box connect` | Verify the server, sign in and remember the endpoint and login. Each process gets its own session. |
| `sskeys box backup` | Review changes for all active and archived keys. |
| `sskeys box restore` | Recover from the current account's encrypted vault. |
| `sskeys box sync` | Compare both sides. For conflicts, keep Local, keep Box, inspect the differences or skip. |
| `sskeys box migrate` | Copy to another reachable server and verify the destination by reading back each key. |
| `sskeys box offline` | Sign out and stop offering uploads until explicitly reconnected. |

For example, when two devices change the port of the same server, **X** shows both versions. Choose **3** for details and **4** to leave both alone. A newer change made after preview requires another comparison. The original `sskeys sync` still rebuilds local aliases.

**Changing servers.** Use **O → M** with both servers reachable. The CLI opens each source record locally and seals it for the destination account. The old vault stays intact. Choose **O → C** to switch after verification. If both servers use the same IP and port, use **G** to restore everything locally before the switch, verify your keys, configure the replacement and use **P**. Keep the original or a separate recovery file until a clean restore succeeds. This transfers SSH identities, leaving VPN profiles, remote access policies and other SSH files alone.

**Password changes.** Box operators share public key details. Each account unlocks its own private copies using its Box password. Use Account to change the password while the original is known. An administrative reset cannot decrypt a populated vault. Keep an independent recovery file for critical keys. See [security notes](docs/security.md#box-vault).

## Run from GitHub

The launchers use a published GitHub release. Check `sskeys --help` for `box sync`. If your release lacks this command, [build from source](#build-and-release). Download the launcher, inspect it, then run it.

**Windows PowerShell**

```powershell
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/50UM3N/sskeys/main/run.ps1 -OutFile .\run.ps1
Get-Content .\run.ps1
.\run.ps1
```

**macOS or Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/50UM3N/sskeys/main/run.sh -o run.sh
cat run.sh
sh run.sh
```

The launchers download one binary and compare its SHA-256 digest with the release's `checksums.txt`. This detects a mismatch. Both files come from the same GitHub repository. Only run a launcher and release you trust. For a specific version, replace `main` in the launcher URL with a tag and set `SSKEYS_VERSION` to the same tag, for example `v1.0.0`.

Choose **Install sskeys** in the menu or run `.\run.ps1 install` or `sh run.sh install`. The command copies the binary to `~/.local/bin` and prints PATH instructions if needed. It leaves shell profiles and the registry alone. On Windows, `~` is your user profile directory.

Run `sskeys version` to see the current build. `sskeys check-update` explicitly queries [GitHub's latest release](https://docs.github.com/en/rest/releases/releases#get-the-latest-release). Run the launcher again with `install` to replace your installed copy after confirmation.

## First connection

1. Open **7  WireGuard**. With an existing profile choose **C  Connect**. Otherwise paste one trusted client profile, enter `END` on a separate line and confirm saving. A native terminal hides the paste.
2. Check the endpoint, routes and DNS. A default route can interrupt a remote SSH session. Confirm **Connect until you exit sskeys?**
3. If tools are missing, review the installer and packages. Approve installation to continue in the same session. You can decline and keep working locally. To retry after a failed installation, choose **7 → C**. The saved profile stays in place.
4. Wait for **Connected**. Keep the menu open while using the VPN in another terminal or browser. **7 → S** shows the last handshake. An old handshake alone cannot establish expiry.
5. Choose **7 → D** to disconnect and stay in the menu, or **0** to quit and disconnect. The saved profile and installed tools remain available for next time.

| System | Automatic setup after confirmation |
| --- | --- |
| Linux | Uses apt, dnf, pacman, zypper or apk for missing tools and profile-specific helpers. Run as yourself with sudo available. The system needs WireGuard support. |
| macOS | Uses existing [Homebrew](https://formulae.brew.sh/formula/wireguard-tools) or [MacPorts](https://ports.macports.org/port/wireguard-tools/). Run as yourself and authorize the tunnel with sudo. |
| Windows | Open sskeys as Administrator for VPN actions. It verifies the official x64 or ARM64 [WireGuard installer](https://download.wireguard.com/windows-client/) before installing without launching the tray application. |

For direct use, `sskeys vpn up` stays open until Enter, Ctrl+C or end of input. `sskeys vpn setup` imports or replaces a profile. `sskeys vpn status` is read-only. A failed handshake closes a newly started tunnel. If a previous version left a tunnel running, inspect it and use **Disconnect** or `sskeys vpn down` to remove it explicitly. For forced shutdowns see [cleanup limitations](docs/security.md#wireguard-session).

## Server login

Run `sskeys server`. Choose an alias such as `staging`, enter the IP or DNS name, SSH user, port and optional jump host alias. Enter a passphrase to protect the new Ed25519 private key. Empty passphrases require confirmation.

Have an authorized administrator append the **public** line printed by sskeys to the target user's `~/.ssh/authorized_keys`. Keep existing access until the new login works. Connect with `ssh staging`.

```sh
sskeys show staging
sskeys edit staging
ssh -G staging
```

## GitHub deploy key

Run `sskeys github` and supply a repository URL such as `https://github.com/example/project` or `git@github.com:example/project.git`. Choose the suggested alias `gh-example-project` or enter your own.

Open the repository's **Settings → Deploy keys → Add deploy key** and paste only the public line. Select **Allow write access** if this key needs to push. The local access choice records your intent. GitHub grants the actual permissions. See [GitHub's deploy key guide](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys#deploy-keys).

For a new checkout, use the alias URL printed by sskeys.

```sh
git clone git@gh-example-project:example/project.git
```

For an existing checkout, run this inside it.

```sh
sskeys link gh-example-project .
```

After confirmation, this changes the local `origin` for that matching GitHub repository. It checks [Git's fetch and push destinations](https://git-scm.com/docs/git-remote) and refuses an unrelated origin, credentials in the URL, multiple URLs or a separate push URL. Use your usual `git pull` and, if permitted, `git push`.

## Export a public key record

Choose **E  Export public JSON** and an active key, or run

```sh
sskeys export staging
```

Copy the single JSON line into an inventory that accepts this format. Check the destination and compare its fingerprint with `sskeys show staging`. A server export includes the alias, public key, host, username, port and optional jump alias. A GitHub export includes the alias, public key, repository and requested write access. Treat the destination details as sensitive.

The command writes to standard output. It never sends a key, contacts a destination or changes local settings. See the [export format](docs/design.md#public-export).

## Back up and restore a private key

Use **B  Encrypt key backup** or run the command below in a trusted terminal. Choose a new file in a private directory.

```sh
sskeys backup staging staging.sskeys.json
```

Unlock the existing SSH key if prompted. Enter a **separate recovery passphrase** twice, 12 to 256 bytes. Use a long, unique passphrase and keep it separate from the backup. Losing it makes the encrypted backup unusable.

The file contains the encrypted private seed, public key and destination, signed by the SSH identity. **The destination and public key remain readable.** The command creates a local file. Transfer only that file to trusted backup storage. Keep the original key until you have tested recovery.

On a new machine, use **R  Restore backup** or run

```sh
sskeys restore staging.sskeys.json
sskeys show staging
```

Compare the displayed fingerprint with a trusted copy from the original device, check the destination and confirm. Enter the recovery passphrase, then choose a new, nonempty local SSH passphrase different from the recovery passphrase. The restored key has the same fingerprint. Review any jump host alias on the new machine before connecting.

If a different key uses the original alias, choose another alias with `sskeys restore staging.sskeys.json staging-alt`. Restore refuses to replace a managed key, an existing key file or a conflicting SSH alias. **If an inventory entry still exists but its private file is missing**, recover on a clean user profile or a new machine. Keep the old inventory, public file and SSH settings intact while checking the recovered identity. A different alias on the original profile cannot bypass the duplicate identity check.

See the [recovery format](docs/design.md#encrypted-recovery-file) and [security notes](docs/security.md).

## Local files and recovery

| Location | Contents |
| --- | --- |
| `~/.sskeys/keys.json` | Purpose, alias, connection settings or repository, key filename, fingerprint and creation time |
| `~/.sskeys/id_ed25519_*` | Private keys and their `.pub` companions |
| `~/.sskeys/sskeys.conf` | Saved WireGuard client profile, including its private key |
| `~/.ssh/config` | A managed section above the existing OpenSSH settings |

If `sskeys status` reports **Out of sync**, inspect the settings and run `sskeys sync` to rebuild the managed section. `sskeys archive staging` removes an alias while keeping both key files and the record. Update any external inventory and remove access separately on the server or GitHub.

Keep `~/.sskeys` private. Check [security and limitations](docs/security.md) for profile restrictions, file permissions and existing SSH settings.

## Build and release

From the folder containing `go.mod`, use a current Go toolchain supporting Go 1.26 or later.

```sh
go mod verify
go vet ./...
go test ./...
go run . --local
go build -trimpath -o sskeys .
```

On Windows, build with `go build -trimpath -o sskeys.exe .`. Run `sskeys --help` for the full command list and `sskeys licenses` for the [Go dependencies' license](THIRD_PARTY_LICENSE.txt).

In the standalone repository, a push of a version tag such as `v1.0.0` triggers [the release workflow](.github/workflows/release.yml). It checks the CLI on three runner platforms, builds six binaries and publishes them with checksums. The launcher and update URLs assume a public `50UM3N/sskeys` repository.

# sskeys

Manage SSH keys on your machine. Import an existing SSH setup, use one identity for several servers, or create separate GitHub account and deployment keys. Test access from this machine, keep working offline, or back up to a compatible Box with an approved app token.

```text
sskeys                                 Open the menu
sskeys status                          Check keys, OpenSSH settings and the tunnel
sskeys --local server                  Create a server login key without the VPN panel
sskeys --local github                  Create a repository deploy key without the VPN panel
sskeys account                         Create a GitHub account identity
sskeys import                          Verify an existing server identity before saving
sskeys local                           Create an unassigned key
sskeys verify staging                  Test a saved key against its destination
sskeys verify --all                    Check every active destination
sskeys doctor                          Inspect local SSH configuration and identity files
sskeys list                            See local keys and their purposes
sskeys show staging                    Print the public key and setup instructions
sskeys export staging                  Print a public JSON record for an inventory
sskeys backup staging key.sskeys.json  Write one encrypted recovery file
sskeys restore key.sskeys.json         Recover a key on a new machine
```

The CLI runs as one binary on Windows, macOS and Linux, on x86-64 and ARM64. Generating keys requires no additional tools. Use OpenSSH to log in and Git with SSH for checkouts. Only the VPN actions require WireGuard.

## Install on Windows

1. Open [GitHub Releases](https://github.com/50UM3N/sskeys/releases). From v2.4.0, choose **sskeys-windows-amd64-setup.exe** for Intel or AMD, or **sskeys-windows-arm64-setup.exe** for Windows on Arm. Use the installer only from a source you trust. Compare its SHA-256 with the corresponding entry in `checksums.txt`.
2. Run the installer as your regular Windows user. It adds a Start menu shortcut and adds `%LOCALAPPDATA%\Programs\sskeys` to your user PATH. No PowerShell script or policy change is required.
3. Open a new terminal and run `sskeys version`, then `sskeys`. If you previously installed a portable copy, `where.exe sskeys` shows which copy Windows finds first.

The setup files are unsigned. The Arm installer runs a 32-bit x86 setup program and installs the native ARM64 CLI.

**Updates** are optional. Enable the checkbox during setup or use **8 → Update settings** in the installed CLI. The interactive menu checks GitHub at most once a day and verifies the download before applying it after normal exit. With a configured Box, automatic installation waits for a compatible catalog. Elevated, offline and `--local` sessions skip automatic checks. Press **9** for a manual check. No scheduled task or update service is installed.

To uninstall, open **Settings → Apps → Installed apps → sskeys → Uninstall**. The installer removes the PATH entry it added. Your SSH files, local sskeys data, saved Box credentials and WireGuard profile stay on the computer. Before giving up a device, sign out with **O → 5** and revoke its token in Box Security.

## Using the menu

Use the arrow keys and Enter on a supported terminal, or type a shortcut or command name and press Enter. Narrow screens and plain terminals use the line prompt. For example, `4` or `show` opens the active key list. Select a key by alias or by row, such as `#2`. Enter with no selection takes you back. At an ordinary terminal prompt, `:back` cancels the form. For a hidden passphrase or VPN paste, use Ctrl+C.

Press Enter at the main menu to refresh, `?` for commands, or `0` to quit. The menu checks a configured Box over the current connection before offering a saved VPN profile. A remembered app token can resume an approved session on startup. Use `sskeys --local` to skip the automatic VPN and Box checks. The menu adapts to narrow terminals. Set `NO_COLOR=1` to disable colors.

Run `sskeys status` for a read-only report. For example, after adding two keys you might see

```text
  Local keys   2 active   0 archived
  OpenSSH      Managed aliases in sync
  WireGuard    Disconnected   Profile saved
```

The list below the summary checks for a private file and compares the public fingerprint to the inventory. The destination grants access separately. `sskeys --local status` skips WireGuard and Box.

## Import an existing SSH setup

On the old computer, open **I → 1** to review `~/.ssh`. Use **I → 2** for a specific config, **3** for one private key or **4** for a copied SSH folder. To work completely offline, run `sskeys --local discover`.

1. Review the counts for hosts, local files, external paths, unresolved entries and skipped hosts. Use **D** on a highlighted group to see the path and every destination. Line mode prints the details inline. Select the files and aliases to keep. Use arrows and Space, then Enter to review. **A** selects all, **N** clears and **Q** cancels. In a line prompt enter numbers such as `1,3`. Nothing starts selected.
2. A path marked **external** requires its own approval, even after **A**. Check the full path and hosts, then press **Y** to let sskeys inspect and read that file. **F** lets you supply a different file, **S** keeps only the destination details locally and Enter skips the group. Missing files and unsupported paths do not silently fall back to another identity.
3. Confirm suggested default keys for hosts without an explicit `IdentityFile`. If several files might apply, choose the right one. For a missing key, locate the private file or press **S** to save the connection details locally. Return with **I → 5** to attach it later. A config alone cannot recover a private key.
4. Choose **Local only** (default), **Ask before sync** or **Sync with Box**. Unlock protected keys when prompted. Check the fingerprint and all destinations before saving. A repeated fingerprint reuses the existing copy. Each identity has one policy for all of its destinations.
5. Optionally verify access from this device. With **Sync with Box**, review the imported identities and confirm before anything uploads. Use **V** to retest individual destinations later.

The importer reads basic host settings, including login, port and a single jump alias. It resolves relative paths and `~/.ssh/` inside the selected folder. Other `~/` and `%d/` key paths refer to the current user’s home. Absolute local key paths outside the selected directory are grouped by path. An external file remains unchecked until you allow access. SSH config commands never run. Review unsupported expansion, links and conditional rules manually. Includes stay inside the selected folder. Import creates independent copies. Your original files and SSH config stay in place. Later edits to originals do not update the copies.

Use **M** or `sskeys preferences` to change sync policy, link or detach a server, or enable managed aliases. Each key can have up to 65 destinations. They have equal standing. Detaching the last one keeps the local key pair. Detaching a destination leaves access on that server unchanged. **M → 5** can set a default key for unmatched hosts on this computer. This can expose the public identity to other SSH servers. Review wildcard rules and included configs first. GitHub has a separate default in **2 → 3**.

**P**, **G** and **X** offer a picker when multiple keys need work. To force selection even in line mode use `sskeys box backup --select`, `sskeys box restore --select`, `sskeys box sync --select` or `sskeys box migrate --select`. A full transfer includes all linked destinations. When restoring a new identity you can choose just some aliases. Partial restores stay local to protect the full backup. Local-only keys are excluded, including during migration. Changing the policy does not remove old backups. The independent **B** recovery file covers only the selected alias.

## Authorize this server

Run `sskeys authorize` or choose **A** while logged in to the **server account that should accept SSH logins**. Keep the current session open until a second login succeeds. The CLI edits only this account's `~/.ssh/authorized_keys`. Check whether the SSH server uses a different file, especially for Windows administrators.

1. In Box Security create a **Public keys only** token for this server. Connect with **O**, approve the device, then choose **A → 1** or `sskeys authorize box`. Select the existing key by name and fingerprint. The server needs only the public line. Full access also works, but allows private key recovery.
2. For an offline server use **A → 2** or `sskeys --local authorize paste` instead. Paste the single public line from **4** on the connecting computer. Type `END` on its own line. Do not paste a private key.
3. Check the account, file and SHA-256 fingerprint against the connecting device before confirming. Anyone with the matching private key could gain access. Existing entries retain their options. A matching entry is never added a second time.
4. After a Box selection you can separately confirm sharing an SSH alias, address, login and port with Box. Choose an address the connecting device can reach. If registration fails the local key stays installed. Check Box, then retry **A → 1** if needed.
5. On the connecting device review **X** to bring in the new destination or use **M → 2** to link it locally. Verify that alias with **V → 1**, then review **X** to send the result. A new destination stays unverified until a successful check.

Use **A → 3** (`sskeys --local authorize list`) to inspect fingerprints and line numbers. **A → 4** (`sskeys --local authorize remove`) removes just one line after you type the last eight fingerprint characters and confirm. Check another way in first. Existing SSH sessions, other entries and Box records stay in place. Avoid simultaneous edits to this file.

## Using Box

The local inventory works without a server. If you already have v1 keys, keep the same user profile. Nothing uploads on startup.

### Check compatibility

Starting with v2.2.1, the home screen shows the Box SSH API version and whether it is compatible. Use **O → 4** or `sskeys box check` to see both versions. Update Box SSH API to v2.3.2 before using sskeys v2.5.0 online. This API accepts CLI versions from v2.3.0 up to, but excluding, v2.6.0.

| Message | What to do |
| --- | --- |
| **Update sskeys** | Use **9** to check releases, install a supported CLI and reopen it. |
| **Update Box** | Ask the Box operator to update the API and dashboard together. Refresh with Enter. |
| **Check the Box API** | Check that the catalog and version headers come from the same deployment. |

An incompatible pair blocks Box sign-in and transfers. Local SSH commands and `--local` still work. Keep your existing token and keys. A pre-v2.2.1 CLI may show HTTP 426 when connecting to a newer Box. Upgrade the CLI first in that case.

### Set up a device

1. Deploy the matching Box API and dashboard before syncing linked destinations. On the dashboard open **Security → Create token**, choose a unique name for this device, the needed scope and an expiry. Confirm with your Box password and save the token when shown. The default metadata scope can only list records. Choose full SSH access for two-way sync.
2. Connect WireGuard if needed. Choose **O → 1**. Enter the server IP and HTTPS port (default 443). If prompted, enter a direct CA URL or choose a local file. Check the SHA-256 fingerprint independently with your administrator before approving it. The CLI verifies the server and catalog before keeping a copy of the CA for sskeys.
3. Paste the app token at the hidden prompt. On first use, press **O** to open the approval link or **C** to copy it. You can use another trusted browser with access to Box. Signing in there returns you to this request. Match both the device ID and code, then approve. Wait for the terminal to confirm. Optional secure storage uses Windows Credential Manager, macOS Keychain or a Linux Secret Service. If that fails, you can opt into a separate [encrypted local store](#remember-a-token-on-a-server).
4. Choose **P** to review eligible keys for backup. Review the destinations and archived entries. Approving sends the public settings and an encrypted copy of each private key with its SSH passphrase. Unlock previously protected keys when prompted. A failure on one key leaves successful transfers in place.
5. After an interactive create, edit, archive or file restore, you can decline the upload and compare later. **O → F** remembers offline mode. Use `--local` to suppress Box for a single invocation.
6. Use **G** on a new computer to restore your account's keys. Verify fingerprints and destinations. The CLI recreates the original OpenSSH files and rebuilds only its managed SSH configuration. Existing file paths and conflicting aliases have additional checks.

| Command | Behavior |
| --- | --- |
| `sskeys box` | Open the Box menu. |
| `sskeys box connect` | Configure the server and sign in with a device-bound app token. |
| `sskeys box certificate` | Verify a replacement certificate for this Box. |
| `sskeys box token` | Enter a new app token. |
| `sskeys box store` | Save the current app token on this device. |
| `sskeys box login` | Resume access for a configured server. |
| `sskeys box check` | Check VPN, TLS, CLI and API versions, required endpoints, account and vault access. |
| `sskeys box security` | Open the token and session controls in Box. |
| `sskeys box list` | List keys and all linked destinations with metadata, backup, restore or full access. |
| `sskeys box logout` | Sign out and forget the locally stored token. |
| `sskeys box backup` | Review eligible active and archived keys. |
| `sskeys box restore` | Recover from the current account's encrypted vault. |
| `sskeys box sync` | Compare both sides. For conflicts, keep Local, keep Box, inspect the differences or skip. |
| `sskeys box migrate` | Copy to another reachable server and verify the destination by reading back each key. |
| `sskeys box offline` | Sign out and stop offering uploads until explicitly reconnected. |

### Remember a token on a server

Already signed in for this run? Use **O → K**. Accept the system credential store prompt. If it is unavailable, sskeys asks separately whether to save an encrypted copy instead. Choose a unique local passphrase of at least 12 characters. Declining both options keeps access only for this run.

On a later run use **O → 6** or start a Box action and unlock once in an interactive terminal. Your passphrase stays on the device. Sessions still expire and Box still checks the token and device. **O → 5** signs out and forgets the saved credential. If the original token was never saved, enter it once with **O → 3**. If you lost it, rotate it in Box Security.

**Lost device or reinstall.** Another installation cannot use your token on its own. Choose replacement and approve the new device from the one-time link. Approval ends the old device's sessions. Keep the new terminal open to collect the rotated token. If interrupted, rotate in Box Security and sign in again. For a lost token, revoke it and create a new one. Never copy the device signing file to another computer.

**Access levels.** Public keys only permits choosing public keys and registering server destinations with **A**. A server with this scope cannot open vault copies or view other destinations. Metadata permits reading the public inventory. Backup permits listing and uploading. Restore permits listing and reading private copies. Full access permits both. A migration needs restore or full access on the source and full access on the destination for readback. The new connection is temporary.

For example, when two devices change the port of the same server, **X** shows both versions. Choose **3** for details and **4** to leave both alone. A newer change made after preview requires another comparison. The original `sskeys sync` still rebuilds local aliases.

**Changing servers.** Use **O → M** with both servers reachable. The CLI opens each source record locally and seals it for the destination account. The old vault stays intact. Choose **O → 1** to switch after verification. If both servers use the same IP and port, use **G** to restore everything locally before the switch, verify your keys, configure the replacement and use **P**. Keep the original or a separate recovery file until a clean restore succeeds. This transfers SSH identities, leaving VPN profiles, remote access policies and other SSH files alone.

**Password changes.** Box operators share public key details. Each account unlocks its own private copies using its Box password. Change the password under Account while the original is known. Password changes and resets revoke all app tokens. Create fresh ones afterwards. An administrative reset cannot decrypt a populated vault. Keep an independent recovery file for critical keys. See [security notes](docs/security.md#box-vault).

## Run from GitHub

The launchers use a published GitHub release. Check `sskeys --help` for `box token`. If your release lacks this command, [build from source](#build-and-release). Download the launcher, inspect it, then run it.

**Portable Windows launcher** (optional, where PowerShell scripts are permitted)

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

For a portable copy choose **Install sskeys** in the menu or run `.\run.ps1 install` or `sh run.sh install`. The command copies the binary to `~/.local/bin` and prints PATH instructions if needed. It leaves shell profiles and the registry alone. On Windows, `~` is your user profile directory.

Run `sskeys version` to see the current build. `sskeys check-update` explicitly queries [GitHub's latest release](https://docs.github.com/en/rest/releases/releases#get-the-latest-release). Run the launcher again with `install` to replace your installed copy after confirmation.

## First connection

If another VPN or the local network already reaches Box, leave it running. sskeys tests the configured Box over HTTPS before suggesting a connection. A certificate, login or compatibility error needs attention in **O**, even with an active VPN.

Use **O → 4** to inspect connectivity, the selected network interface, visible VPNs, TLS and account status. **7 → S** or `sskeys vpn status` checks the saved profile and routing conflicts. Some platforms cannot identify every tunnel or route. A matching route does not prove that Box is available.

On a conflict you can retry Box on the existing network, work offline for the rest of this run, or inspect details. Address collisions, duplicate identities visible to WireGuard, overlapping routes and incomplete route inspection block a new tunnel. Ordinary exit disconnects only a tunnel started during this run.

Follow these steps to start a new WireGuard tunnel.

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

## Choose an identity

| Menu | Where to run it | What gets access |
| --- | --- | --- |
| **2 → 1** GitHub account | Development computer | Repositories available to one GitHub user |
| **2 → 2** Deploy key | Deployment machine | One repository |
| **1 → 1** Server login | Machine you connect from | One remote SSH user |
| **1 → 2** Import | Machine holding the provider key | The server user tested during setup |
| **1 → 3** Restore | Approved machine with vault read access | Identities selected from Box |
| **1 → 4** Local only | Any machine | No destination until assigned with **5** |

An interactive creation saves the new key first so you can safely install the public line. Answer **yes** after installing it. A failed check offers retry, public line, edit or verify later. Declining a test leaves the new key available. Existing scripted creation commands keep their original inputs and do not start a network check. Use `sskeys verify ALIAS` separately.

## GitHub account

Run `sskeys account` and enter your GitHub username. For example, choose `gh-work` as the alias. Under [GitHub SSH keys](https://github.com/settings/keys) choose **New SSH key → Authentication Key**. Paste only the full public line. Confirm in the terminal to check the account. Accept invitations and [authorize the key for SSO](https://docs.github.com/en/enterprise-cloud@latest/authentication/authenticating-with-single-sign-on/authorizing-an-ssh-key-for-use-with-single-sign-on) as required by each organization.

```sh
sskeys verify gh-work example/site
git clone git@gh-work:example/site.git
sskeys link gh-work ./site
```

**V → 3** tests one repository without changing the account's verification result. **L** reviews an existing checkout's GitHub origin and can set the commit name and email just for that checkout. Another account can have a different alias. Choose **2 → 3** or `sskeys default gh-work` to use this identity with ordinary `git@github.com:example/site.git` URLs. Choose **2 → 4** or `sskeys default --none` to remove this override. The default is specific to this device. Explicit conflicting SSH aliases block a change.

## Check access

Choose **V** or `sskeys checks`. Use **1** for one key, **2** for all active destinations, **3** for an account repository, **4** for local history and **5** for automatic checks. **C** copies the connection or clone command, **P** the public key. On a terminal without clipboard support, copy the printed line. From the main menu **D** checks key files and managed aliases without connecting.

Checks expire after seven days. Startup refresh is opt-in. It has a four-second total budget, skips locked keys, and runs only for previously checked destinations. It is disabled by `--local` and **O → F**. Manual checks contact the selected destination. Use **P** or **X** on the main menu to review and sync the latest results to Box. Reports need a compatible Box, a Backup or Full token, and a copy in your vault. A report can sync without reuploading an unchanged key.

| Result | Next action |
| --- | --- |
| Verified | Check the recorded destination and use the printed alias. |
| Unverified or expired | Run a new check on the device with this key. |
| Access denied | Check the user, installed public line, permissions and any required extra authentication. |
| Identity mismatch | Compare the account or repository with the one holding the public key. |
| Host key changed | Stop and verify the new fingerprint independently with the administrator. |
| Unreachable | Check the VPN, route, host and port. Keep the existing key. |

## Server login

Run `sskeys server`. Choose an alias such as `staging`, enter the IP or DNS name, SSH user, port and optional jump host alias. Enter a passphrase to protect the new Ed25519 private key. Empty passphrases require confirmation.

Use **A** on the server or have an administrator append the **public** line printed by sskeys to the target user's `~/.ssh/authorized_keys`. Keep existing access until the new login works. At first contact compare the host fingerprint against the server console or administrator before allowing a hashed entry in `~/.ssh/known_hosts`. Connect with `ssh staging` after verification. A verification through a jump host requires a managed server alias for each hop.

For a preconfigured VPS, use `sskeys import`. Pick a private key file or use the hidden paste in a native terminal and type `END` on its own line. Enter its passphrase if prompted. OpenSSH and compatible PEM files can contain Ed25519, two-prime RSA (2048–8192 bits), or NIST P-256, P-384 or P-521 ECDSA. Encrypted PKCS#8 files are unsupported. The import keeps the original in place and saves a managed OpenSSH copy only after authentication succeeds and you approve. A duplicate fingerprint, even in the archive, prevents a second import.

```sh
sskeys show staging
sskeys edit staging
ssh -G staging
```

## GitHub deploy key

Run `sskeys github` and supply a repository URL such as `https://github.com/example/project` or `git@github.com:example/project.git`. Choose the suggested alias `gh-example-project` or enter your own.

Open the repository's **Settings → Deploy keys → Add deploy key** and paste only the public line. Select **Allow write access** if this key needs to push. The local access choice records your intent. GitHub grants the actual permissions. See [GitHub's deploy key guide](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys#deploy-keys).

Confirm in sskeys after adding the key. It checks [which identity GitHub recognized](https://docs.github.com/en/authentication/troubleshooting-ssh/error-key-already-in-use) and reads the matching repository reference advertisement. It never pushes to test write access. For a new checkout, use the alias URL printed by sskeys.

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

The file contains the encrypted key material, public key and destination, signed by the SSH identity. **The destination and public key remain readable.** The command creates a local file. Transfer only that file to trusted backup storage. Keep the original key until you have tested recovery.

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
| `~/.sskeys/checks.json` | Per-device results and startup preference |
| `~/.sskeys/id_ed25519_*` and `~/.sskeys/id_ssh_*` | Private keys and their `.pub` companions |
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

On Windows, build with `go build -trimpath -o sskeys.exe .`. Run `sskeys --help` for the full command list and `sskeys licenses` for the [dependencies' licenses](THIRD_PARTY_LICENSE.txt).

In the standalone repository, a push of a version tag such as `v1.0.0` triggers [the release workflow](.github/workflows/release.yml). It checks the CLI on three runner platforms and builds six binaries plus both Windows installers. The release includes all eight SHA-256 entries in `checksums.txt`. For a local Windows build, place both native executables in `dist` and run `./packaging/windows/Build-Installers.ps1 -Tag v2.5.0 -Directory dist -FetchCompiler` from a development shell. Use `-Compiler PATH` for an existing Inno Setup compiler. The launcher and update URLs assume a public `50UM3N/sskeys` repository.

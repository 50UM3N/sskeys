# sskeys

Create an SSH key for a server or a GitHub repository on the machine where you run the command. The interactive menu starts with a WireGuard connection check. Press Enter to keep working locally.

```text
sskeys                         Open the menu
sskeys --local server          Create a server login key without the VPN panel
sskeys --local github          Create a repository deploy key without the VPN panel
sskeys list                    See local keys and their purposes
sskeys show staging            Print the public key and setup instructions
```

The CLI runs as one binary on Windows, macOS and Linux, on x86-64 and ARM64. Generating keys requires no additional tools. Use OpenSSH to log in and Git with SSH for checkouts. Only the VPN actions require WireGuard.

## Run from GitHub

These commands require a published GitHub release. Before the first release, [build from source](#build-and-release). Download the launcher, inspect it, then run it.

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

1. Install [WireGuard for Windows](https://www.wireguard.com/install/) in its usual Program Files location, [wireguard-tools for macOS](https://formulae.brew.sh/formula/wireguard-tools) with `brew install wireguard-tools`, or your Linux distribution's WireGuard tools with `wg` and `wg-quick`. On Linux, a profile with DNS servers may also need `resolvconf`.
2. Run `sskeys`. Choose to paste a profile or press Enter to skip. Use one trusted client profile per machine. In a native terminal the paste is hidden. Enter `END` on a line by itself.
3. Review the endpoint, routes and DNS servers before saving and connecting. A default route can interrupt the SSH session you are using. Windows tunnel changes require an Administrator terminal. On Unix, run the CLI as yourself and authorize the WireGuard step with sudo.
4. Run `sskeys vpn status` to check the latest handshake. The panel offers a replacement profile if the peer stops responding. An old handshake can also mean the peer is idle or offline. The CLI has no central service to confirm expiry.
5. Run `sskeys vpn down` when finished. The Windows tunnel service can persist across reboots. Skipping the panel leaves existing connections alone.

`sskeys vpn setup` imports or replaces a profile. `sskeys vpn up` connects using the saved profile. A handshake timeout leaves the tunnel available for inspection. Check the routes and use `sskeys vpn down` if the tunnel is no longer needed.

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

## Local files and recovery

| Location | Contents |
| --- | --- |
| `~/.sskeys/keys.json` | Purpose, alias, connection settings or repository, key filename, fingerprint and creation time |
| `~/.sskeys/id_ed25519_*` | Private keys and their `.pub` companions |
| `~/.sskeys/sskeys.conf` | Saved WireGuard client profile, including its private key |
| `~/.ssh/config` | A managed section above the existing OpenSSH settings |

Run `sskeys sync` to rebuild the managed section after an interrupted write. `sskeys archive staging` removes an alias while keeping both key files and the record. Remove access separately on the server or GitHub. V1 has no key upload, central inventory, catalog, remote provisioning or remote revocation.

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

# Maintaining sskeys

- Keep all build inputs inside the module. The release workflow runs with this folder as repository root.
- Keep private material out of process arguments, error text, inventory and diagnostics. Validate each new SSH or WireGuard field before serializing it.
- Verify formatting with `gofmt -l .`, then run `go mod verify`, `go vet ./...` and `go test ./...`. The last command builds packages when there are no Go test files.
- Exercise local commands in a temporary user profile. Check a generated identity with `ssh-keygen -lf` and the generated config with `ssh -F PATH -G ALIAS`. Use synthetic profiles for VPN parsing. The release workflow also exercises create, list, show, sync and archive on native runners.
- Keep asset names aligned between `run.sh`, `run.ps1` and the release workflow. A changed repository name requires updating the launchers, Go module imports, update checker and README together.
- Keep `status` read-only and the automatic WireGuard probe noninteractive. Verify narrow terminals, redirected output and `NO_COLOR=1` after changing menu rendering.
- Verify `box backup`, `box sync`, `box restore` and `box migrate` against disposable HTTPS endpoints. Exercise conflicts, cancellation, wrong credentials, untrusted certificates and unchanged transfers. Compare the original and restored OpenSSH files and inspect logs and local preferences for private material. Keep the v1 file format independent of the account vault.
- Exercise installation in isolation. Check decline, failure, retry with a saved profile and the tool lookup after installation. Run `shellcheck run.sh internal/vpn/session.sh`. Verify exit, EOF, Ctrl+C, handshake timeout and preservation of an existing tunnel with disposable peers or simulated services.
- Verify `sskeys export ALIAS` on both purposes. Standard output must contain exactly one public JSON object on success and no record on failure. A changed fingerprint, archived alias or private file in place of a public file must fail safely.
- Round-trip `backup` and `restore` in separate temporary profiles. Compare public fingerprints, exercise damaged files and incorrect passphrases, and check alias conflicts and file preservation. Keep the [signed field order](design.md#encrypted-recovery-file) stable across producers and consumers.

- Test setup against a temporary HTTPS server with a separate CA. Verify that rejecting trust or approval preserves local keys and that the exact terminal fingerprint matches the browser. Keep links free of credentials. Check device replacement invalidates previous sessions, token scopes are enforced on the server, and offline and `--local` do not contact Box automatically.
- Never store an app token in a file. Exercise secure-store refusal and unavailability as well as opt-in, automatic resume and logout with a disposable account. Keep the separate installation key out of all backup and migration paths. Test arrow keys and line-mode menus independently.

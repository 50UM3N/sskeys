# Scope

An operator at a laptop or server needs a fresh SSH identity for a specific machine or repository. For example, `sskeys --local github` on a deployment host creates a key on that host. A laptop running the same command gets its own identity.

The operator chooses which public key to authorize at the destination. Local operations require no accounts, API address or network connection. The VPN panel manages one optional system tunnel. Version checks are explicit.

V1 excludes shared key storage, remote access audits, automated registration, rotation and revocation.

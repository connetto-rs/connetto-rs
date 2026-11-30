# 22: End-to-end encryption

This chapter owns sealed data, the user data only its owner and the principals it is shared with can read, and nobody running the deployment can. Nothing in it is built. [R119](../../plans/master-implementation-plan.md#r119-end-to-end-encryption-a-design) is the design phase that completes it, and the phases that build it derive from that design. A statement marked **Decided** was taken with the maintainer, one marked **Proposed** is the starting shape R119 settles, and the questions still open are listed in R119. How a replica is encrypted on its device is [14-at-rest-encryption.md](14-at-rest-encryption.md), and how a deployment protects what it stores is [20-deployment.md](20-deployment.md#encrypting-what-a-deployment-holds-at-rest).

## The adversary

**Decided (2026-11-29).** The adversary is the server. A sealed value is readable only by the user and the principals the user shared its key with. The server process, its database, its backups, its standbys and its operators hold only ciphertext, wrapped keys and public keys, so a server that is compromised, subpoenaed or run by someone the user does not trust learns no sealed plaintext.

**Decided (2026-11-29).** No cryptography runs on the server. No `pgcrypto` or `pgsodium` call encrypts or decrypts sealed data, and no key that opens sealed data reaches the server, its logs or its SQL.

**Decided (2026-11-29).** Every defence against a compromised server is in scope. Clients check signed grants and memberships, signed wraps and signed writes, public keys are published through key transparency, and rollback and fork detection let a client notice a server that shows it an older or a different history than other clients see.

## What is sealed

**Decided (2026-11-29).** The schema declares which columns can be sealed, and a resource is marked sealed when it is created and stays sealed. The declared columns of a sealed resource's rows are ciphertext on the wire, in Postgres and in every backup. A sealed resource is never granted to `everyone` or `signed_in`, so public material stays plaintext on the server, where it can be moderated.

The server cannot read a sealed value, so no policy, `CHECK` constraint, trigger, subql filter or server-side aggregate can depend on one. Which of these the build refuses over a sealed column, and the `SQLippy` rules that report them, are open in R119.

## Keys

**Decided (2026-11-29).** The key tables live in connetto-schema's core, beside `grantees`, `grants` and `resources`, so every deployment on the standard schema has them and rls2fga and pg2sqlite translate their policies like those of any other core table.

**Proposed.** The shape follows Jazz groups, Keyhive, Proton Drive and Matrix cross-signing.

- Every grantee that can hold keys, a user, an installation, a team, an organization or a link, has a key pair per epoch. `everyone` and `signed_in` hold none.
- Every device of a user or an installation has an encryption key and a signing key, certified by a device the principal already trusts.
- Every resource has a symmetric key per epoch.
- Each wrap mirrors a relation the core already has. A principal's private key is sealed to its devices, a team or organization key to its members after `memberships`, `team_members` and `team_parents`, a resource key to a grantee after `grants`, and a child resource key under its parent's after `resource_parents` and the project of an ownable, so a grant on a folder reaches everything below it and moving a resource re-wraps one key.
- A sealed column carries its key epoch, its ciphertext under XChaCha20-Poly1305 with the table, row, column and epoch as associated data, its author device and a signature. The associated data keeps a server from moving a ciphertext into another row.
- Key and wrap rows are append-only. A wrap is readable only by its recipient, through `authz.caller_grantees()`, and inserting one requires the share right `grants` already checks.

**Decided (2026-11-29).** A user fetches the public keys of the principals the user can already name in a grant, so key lookup reveals nothing granting does not.

## Removing access

**Proposed.** A removal of access, a grant deleted or expired, a membership deactivated, an organization block, a device revoked, a team or resource moved, marks the affected keys due for rotation through a trigger, and the marker reaches clients through subql. The server cannot rotate a key it cannot read, so the next client allowed to share mints the next epoch, wraps it to the remaining holders and re-wraps the descendants. A removed principal keeps whatever it already decrypted, which no design can take back, and opens nothing written under the new epoch.

R119 writes the full table of every event that grants or removes access against every key it touches before any of this is built.

## Bots and agents

**Decided (2026-11-29).** An installation reaches sealed data by an explicit share. It has its own key pair and opens a sealed resource only once that resource is shared with the installation, like any user, so sharing with a bot is a visible act that puts the data in reach of whoever runs it. A delegated agent acting for a user ([12-identity-session-capability.md](12-identity-session-capability.md#bots-lists-and-installations)) never receives the user's keys, and sees sealed data only where it is shared with its installation.

## Recovery

**Decided (2026-11-29).** A user recovers sealed data with an offline recovery code or a synced passkey, either of which unwraps the user's keys on a new device. No key escrow exists on the server. A user who loses every device, the recovery code and the passkey loses the sealed data.

## The browser

**Decided (2026-11-29).** The browser client seals and opens like a native one. The code a browser runs comes from the server this chapter treats as the adversary, so the web client publishes a WAICT (Web Application Integrity, Consistency and Transparency) integrity manifest, and a browser enforcing WAICT refuses code the manifest does not name. A browser without WAICT trusts whatever code the server serves, and a user who needs sealing to hold against a compromised server uses a native client there.

## Files

**Decided (2026-11-29).** A sealed resource's files are sealed with it. The file server then stores chunks it cannot read, so assembling a file, serving a `Range` and the `ETag` that [18-file-handling.md](18-file-handling.md#server-storage) builds from the plaintext hash all move to the client for sealed files, and deduplication shrinks to chunks under the same key. How is open in R119.

## Abuse

**Decided (2026-11-29).** Abuse in sealed content is answered by reports and reach. A recipient can read what it received, so it reports content together with a franking proof, a commitment the sender's write carried, that shows the reported principal really sent it. A report can therefore be neither forged nor denied, and operators act on it through bans ([R36](../../plans/master-implementation-plan.md#status)). A cap the deployment sets bounds how many principals and links a sealed resource reaches, so sealing does not serve as a channel for mass distribution. No device scans content before sealing it.

Content exchanged between holders of a key who never report it stays invisible to the deployment. That is the property this chapter exists to give, and any mechanism that let the deployment see it would give the same power to whoever controls the deployment.

## What it does not cover

- **Metadata.** The server sees who shares with whom, when, how often and how much, which columns of a sealed row are empty, and every unsealed column.
- **Availability.** A compromised server can delete, withhold or delay sealed data. Detection of rollback and forks tells a client this happened and cannot undo it.
- **Endpoints.** A device that is compromised, or unlocked in someone else's hands, opens whatever its keys open, which [14-at-rest-encryption.md](14-at-rest-encryption.md#threat-model-boundary) bounds.

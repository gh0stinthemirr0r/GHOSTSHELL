# GhostVault and GHOSTSHELL security

> Design, file formats, connection policies, threat model and limits for Windows x64 0.3.0-preview.3.
> Code: `src/ghostshell-core/src/ghostvault/` (cryptography), `src/ghostshell-core/src/services/vault.service.ts`,
> `src/ghostshell-ssh/src/securityPolicy.ts` and `connectionSecurity.ts`, `src/app/lib/tlsPolicy.ts`.

## What protects what

| Area | Protection | Default |
|---|---|---|
| Secrets (SSH passwords, key passphrases, files) | GhostVault: Argon2id → AES-256-GCM. Without a vault, SSH passwords and key passphrases go to the OS keychain (Windows Credential Manager) | GhostVault once a master passphrase is set |
| Whole configuration | Stored inside GhostVault | Off (*Settings → Security*) |
| Recovery kits, escrow keys, shared bundles | ML-KEM-1024 + ECDH P-384 hybrid encryption; ML-DSA-87 + ECDSA P-384 hybrid signatures | — |
| SSH key exchange | Every post-quantum method the SSH library implements, ahead of every classical one, or nothing else; each tab shows what the server chose | Post-quantum first, classical fallback |
| SSH host and user keys | ML-DSA-44 + Ed25519 host keys preferred for servers not yet trusted, when the SSH library implements them; ML-DSA user keys accepted like any other key file | — |
| HTTPS through Node | Every post-quantum group the TLS library accepts (X25519MLKEM768 first), ahead of the classical ones, or nothing else | Post-quantum first, classical fallback |
| HTTPS through Chromium | Chromium's defaults (X25519MLKEM768 first) | — |
| GhostLine history | AES-256-GCM per command, key from the GhostVault keyring | Protected persistence when GhostVault is available |
| Session logs | AES-256-GCM records + sealed end marker (`.gslog`) | Encryption on when recording is requested |
| Telnet / raw sockets | None possible; warning on connect | Warning on |

Older Tabby vaults can be upgraded on unlock. Review existing security preferences after upgrading. If a legacy plaintext history file exists, importing it preserves the original on disk. Make a verified backup before deleting any earlier files.

## GhostVault

### Desktop process boundary

Each workbench starts a separate GhostVault utility process on demand. The main process restricts requests to the top-level application document, routes each window to its own process and closes the channel on lock, reload, window close, process loss, shutdown or deadline failure. Screen lock and suspend revoke all channels, including any pending unlock. While the operating system reports either condition, a new unlock is refused. A compatibility workspace cannot open the vault.

The utility owns the decrypted master key, identity secrets and keyring. It returns opaque session handles and encrypted stores. Lists contain metadata only. An explicit request can return one secret, an authorized bundle or recovery kit, configuration data or a purpose-specific file key. Operations that create, remove or replace recovery access, transfer secrets or sign a team catalog require a one-use confirmation tied to the operation, its inputs and the encrypted revision. Save recovery kits securely. Anyone with a valid kit and matching store can unlock it.

The renderer and main process still handle entered passphrases, requested output and file keys. An application with desktop privileges, a compromised preload, or another program running as the user can capture input or request data while unlocked. The utility shares the user's operating system privileges. It provides key separation without an independent trusted input path. The separate confirmation and storage checks reduce accidental disclosure and stale writes.

### Why this construction

AES-256 and Argon2id keep their strength against quantum computers: Grover's algorithm at best halves the effective key length, leaving AES-256 at 128-bit security. The everyday unlock path (passphrase → key → vault) is therefore entirely symmetric. Quantum computers break public-key cryptography, so every public-key operation in GhostVault is a **hybrid** of a NIST post-quantum algorithm and a classical one, combined so that the result stays secure while either half does. The choice of ML-KEM-1024, ML-DSA-87, P-384 and SHA-384/512 follows the NSA CNSA 2.0 suite, with the classical half kept as insurance against flaws in young post-quantum implementations.

### Container (GhostVault v2)

```
master key: 256-bit random
  ├─ key slots: the master key wrapped with AES-256-GCM
  │    ├─ passphrase slot: KEK = HKDF-SHA-512(Argon2id(passphrase), slot context)
  │    └─ recipient slots: KEK = hybrid KEM (ML-KEM-1024 + ECDH P-384) to a recovery kit or an escrow vault
  └─ payload key = HKDF-SHA-512(master key, "ghostvault:" + vault id)
       payload = AES-256-GCM(JSON { vault contents, identity secret keys, keyring })
       authenticated data = the canonical header: suite, id, created, generation, identity, every slot
```

Stored in `config.yaml` under `vault:`:

| Field | Meaning |
|---|---|
| `version: 2`, `format: ghostvault` | Container type |
| `suite` | `GV2:Argon2id:AES-256-GCM:HKDF-SHA-512:ML-KEM-1024+P-384:ML-DSA-87+P-384`; anything else is refused |
| `id` | Random vault id (base64url) |
| `generation` | Incremented on every write; authenticated |
| `identity` | The vault's public identity (KEM and signature keys) |
| `slots[]` | Key slots (below) |
| `payload` | `{ nonce, ciphertext }`: 96-bit random nonce, ciphertext with the 128-bit tag appended |

Changing any header byte (a slot, the generation, the identity) makes the payload fail authentication. Untrusted containers are checked structurally before any cryptography runs: Argon2id parameters must lie within memory 19 MiB–1 GiB, 1–10 passes, 1–16 lanes, salt 16–64 bytes; at most 32 slots; known slot types only.

**Passphrase slot.** Argon2id (RFC 9106, version 0x13) with a 32-byte random salt; the passphrase is NFKC-normalised. Profiles: *standard* 64 MiB, 3 passes, 4 lanes (RFC 9106's second recommendation; about 3 s here) and *high* 256 MiB, 3 passes, 4 lanes (about 7 s). The 32-byte Argon2id output goes through HKDF-SHA-512 with the slot context as salt; the result wraps the master key with AES-256-GCM, the slot context again serving as authenticated data. The slot context binds the vault id, slot id, slot type and the KDF parameters, so slots cannot be moved between vaults or have their cost lowered.

**Recipient slot.** The master key is wrapped under a key produced by the hybrid KEM for the slot's public key (purpose `vault <id> slot <slot id>`). The slot context binds the recipient key, the KEM ciphertext, the label and, for escrow slots, the **owner**, the fingerprint of the escrow vault as that vault shows it.

**Keyring.** Two random 256-bit keys inside the payload (history, logs). Each encrypted file gets its own key, `HKDF-SHA-512(keyring key, salt = file id, info = "GHOSTVAULT v2 <purpose> key")`. The keyring and the vault's identity are made once, when the vault is created, and survive master-key rotation and passphrase changes, so rotating never orphans history, logs or bundles; see *Change passphrase* below for what that means.

### Hybrid post-quantum primitives

**KEM** (`pq.ts`): ML-KEM-1024 (FIPS 203) and ephemeral-static ECDH on P-384. The shared key is

```
HKDF-SHA-512( ikm  = ss_mlkem ‖ ss_ecdh,
              salt = SHA-512( length-prefixed: label, mlkem ciphertext, ephemeral P-384 key,
                              recipient ML-KEM key, recipient P-384 key, purpose ),
              info = "GHOSTVAULT v2 hybrid KEM key: " + purpose )
```

This is GHOSTSHELL's own combiner, not X-Wing and not the library's hybrid presets: it hashes both ciphertexts, both public keys and the purpose into the salt, more than X-Wing binds, and keeps ML-KEM's implicit rejection. No third party has analysed it, and nothing else reads its output.

**Signatures**: ML-DSA-87 (FIPS 204) and ECDSA P-384 with SHA-384 over `SHA-512(length-prefixed: label, purpose, message)`. A signature verifies only if **both** halves verify.

**Identity.** Each vault has a KEM key pair and a signing key pair. Its *GhostVault ID* (`ghostvault-id:2:…`) is the public half; its fingerprint is `GV2-` followed by 8 groups of 4 hex digits from SHA-512 over the canonical public key. Secret halves live only inside the encrypted payload.

### Operations

| Operation | What happens |
|---|---|
| Unlock | The renderer service receives an opaque handle for its window after unlocking with a passphrase or recovery kit. Revealing one entry retrieves its value separately. |
| Lock | Lock now, timeout, vault removal, screen lock and suspend invalidate pending work. The main process terminates vault processes on lock. JavaScript cannot guarantee erasure of every earlier copy. |
| Re-confirmation | Unlock or confirmation normally covers 60 seconds. Recipient transfer, secrets backup, escrow enrollment, archive export, vault removal, raw file export and disabling configuration encryption require fresh confirmation. |
| Change passphrase | Replaces the master key and re-derives the passphrase slot, so the old passphrase does not open the new vault file or the secrets and configuration written to it. The identity and the keyring are kept, though: an old copy of the vault file and the old passphrase still give the identity secret keys and keyring, and with them the history and log records written later, bundles later sent to this GhostVault ID, and escrow slots other vaults hold for it. |
| Rotate master key | New master key; passphrase slot re-derived; recipient slots re-encrypted to their stored public keys; identity and keyring kept, with the same consequence. |
| Recovery kit | The public half of a fresh hybrid KEM key pair becomes an active slot after the private kit is saved. Canceling the save leaves the prior slots intact. Verify activation after a failed configuration write. Reader and writer support at most 32 slots including the passphrase. |
| Escrow | An escrow slot grants another GhostVault identity access to the entire vault. Verify its fingerprint independently. To recover, select the original `config.yaml` or an encrypted vault archive and review the proposed additions and replacements. Anyone knowing the recipient ID can prepare a file for that recipient, so verify the source before importing. |
| Remove a slot | Offers *Remove and rotate the master key*. Removing alone stops the slot from opening the current file, but someone holding the removed key and an earlier copy of the file could still learn the master key. Rotating closes that for the master key only: the earlier copy still yields the identity and keyring, as above. |
| Recovery archive | **Save encrypted recovery archive** preserves the vault, identity and keyring. Store this `.gvault` separately from the passphrase or recovery kit. To remove the vault, review and disable configuration encryption first, then choose **Archive and remove vault** and select the saved archive again for verification. Sealed files stay on disk. Restore the archive only into an installation without an active vault. Archived settings remain inactive. |
| Secrets backup | **Back up secrets for this vault only** creates a self-encrypted bundle of the current entries. Opening it requires the existing GhostVault identity. Keep a recovery archive and a working unlock method as well. |
| Share and import | Verify the recipient fingerprint separately, then select the entries to send. Nothing starts selected for sharing. The v2 signed envelope now carries a version 3 encrypted payload with the optional note. Older bundles remain readable and display a warning for visible header notes. Import previews show the sender, recipient, note and destination identifiers. Conflicts start deselected. Applying a selection rechecks the signature, destination and vault revision. |
| Replace compromised identity | Settings → Vault generates a new vault ID, hybrid signing and recipient keys, master key, history key and logs key. Earlier file-key epochs stay encrypted inside the replacement vault for reading historical records. Active encrypted recordings close, and the next history write re-encrypts the retained history under the new epoch. Create fresh recovery kits, re-enroll escrow and distribute the new ID. An offline copy of the old vault is needed to open old inbound bundles or recover other vaults escrowed to the old ID. |
| Tabby vaults | First unlock upgrades PBKDF2-SHA512 and AES-256-CBC vaults to v2 with the same passphrase. **Import secrets from a Tabby vault** stages the entries for review. Verify the source independently because this format lacks integrity protection. Legacy export requires an explicit warning and confirmation. |

The app serializes edits and checks the expected disk revision before writing. A separate SQLite file named `config.yaml.writer.sqlite` holds a writer lock. It contains no credentials. Independent app processes share this lock, and the operating system releases it if a writer exits. GHOSTSHELL flushes and reads back both the managed backup and primary file. A failure before primary replacement leaves the prior active configuration in place. If another window saved a change, reload and review the latest contents before retrying. External editors can ignore this lock. The check cannot detect a full rollback of the local installation while the app is closed.

The public unlock method returns only a success indicator. Configuration loading receives settings separately. GhostLine opens a handle for one authenticated record header per transaction. A new log receives only an append operation, and a recording reader receives only a read operation. Recovery uses a separate file-key purpose. The desktop service retains scoped derived keys and revokes handles at lock. An active recorder may synchronously seal buffered output while closing. These controls reduce the material exposed to other components in the trusted workbench. A process with access to the workbench's memory remains within the trust boundary.

### Tab recovery and recent profiles

Recovery saves tab types, profile IDs, split orientation, ratios and pinned state in Chromium local storage. It resolves profile IDs from the active inventory at startup. Profiles marked **Ephemeral** are omitted from recovery and the recent-profile list. GHOSTSHELL projects older plaintext snapshots to metadata on startup and removes the active legacy entry. External backups and older filesystem copies can still contain their original data.

Enable **Recover encrypted terminal contents** in terminal settings to save scrollback and full tab state. A locked vault leaves the last sealed snapshot in place. Cancelling unlock restores the metadata layout when the corresponding profiles remain available. Disabling recovery clears both active recovery keys.

### Personal settings sync

Sync enrolls devices holding the same GhostVault identity. Share that identity only with devices authorized for the same vault. Each endpoint gets its own OS credential entry scoped to the installation's configuration path. Upgrade removes the legacy token from both the active file and its managed backup. If the OS store is inaccessible, sync pauses and its token must be re-entered.

The sync server receives a signed, encrypted GhostVault bundle containing a versioned revision bound to its HTTPS endpoint and catalog ID. Writers use a strong ETag and conditional PATCH. The sync service must return HTTP 412 if the requested version no longer matches. The desktop refuses unsigned legacy content and servers without a strong ETag. Publish a new catalog from your trusted local configuration to migrate legacy sync data. Incoming revisions require review. If two devices edit at once, review the remote revision or publish the local branch as a new catalog. Revision anchors are local and can be rolled back by someone able to restore the entire local installation.

### Signed team catalogs

An administrator can publish SSH destinations, runbooks, probes and device packs through **Settings → Config sync → Team catalogs**. The source is a JSON file such as the following.

```json
{
  "name": "Network operations",
  "revision": 1,
  "content": {
    "profiles": [{"id": "edge-1", "name": "Edge router", "host": "edge-1.example.net", "port": 22}],
    "runbooks": [{"name": "Before maintenance", "text": "Record interface state and current routing peers."}],
    "probes": [{"name": "Interfaces", "networkOS": "ios", "command": "show interfaces"}],
    "devices": [{"name": "Edge routers", "networkOS": "ios", "probes": ["Interfaces"]}]
  }
}
```

Increase the revision for each publication and choose **Sign catalog file** with the publisher's vault unlocked. Distribute the resulting JSON via an access-controlled HTTPS server or offline file transfer. Team catalog documents are signed and readable by recipients in possession of the file. Keep credentials in the local credential store.

Give recipients the publisher fingerprint through an independently trusted channel. Recipients enter it, fetch the HTTPS URL or open the file, review changed entries and apply. A device checks the cached signature, publisher, revision and expiry again when it supplies the entries. Existing personal profiles are preserved. Team profiles inherit local SSH settings and are available for new launches until seven days after signing, including while offline. At expiry a fresh signed publication is required. The local clock and revision anchors must be trustworthy.

### Managed audit delivery and timed replay

An enrolled installation records policy decisions. Network operations also records acknowledged device checks and change steps, CLI failures and uncertain outcomes after a disconnect. The event includes actor, tenant, issuer, policy revision, ticket, action, result and transport when reported by the operation. Asset identifiers are SHA-256 digests of the authorized resource. Terminal output, credentials and command arguments are excluded.

Managed SSH requires a separate `weak-ssh` grant for a profile using Compatible or Legacy. Local profiles bind a launch hash, RDP profiles bind the gateway and redirection settings, VNC profiles bind input and clipboard modes, and serial ports are checked after resolving an adapter. Decrypting a recording for export requires the `export` grant on `recording-review`. Vault file, recovery-kit, legacy-format and recipient bundle exports have separate resource scopes. Grant validity is checked on use. Access decisions rely on the administrator-protected root, policy and minimum revision deployed with the application. An already-open interactive shell retains the capabilities of its remote account.

Electron encrypts each event with the operating system's secure storage before writing it to the audit directory. The application retains pending events across restarts. A full queue of 10,000 pending records prevents further audited grants. The HTTPS collector in the signed policy must atomically commit an event once per `Idempotency-Key`, then return a successful HTTP status and a JSON object with its `id`. A collector returning 202, a mismatched ID, or a lost response triggers a retry. After a matching acknowledgement, the client retains the encrypted file locally for up to 30 days or the latest 2,000 acknowledgements. Retention is evaluated on recording or delivery. Settings → Security shows queue counts and supports retry.

New encrypted session recordings include authenticated elapsed times per buffered chunk and a distinguished closing frame. **Network operations → Evidence → Open timed recording** plays the authenticated prefix at 1×, 2×, 4× or 8×. The default display masks all output. Revealing original text requires a separate choice and the managed export grant where applicable. Display uses text only. Closing, clearing or locking the vault stops playback. Unclosed files show an incomplete status. Earlier encrypted logs remain decryptable and lack authenticated timing for replay.

### Encrypted history and logs (record files)

```
line 1:   GHOSTVAULT-RECORDS v2 {"created":…,"fileId":…,"kind":…,"vaultId":…}
line n:   base64( nonce ‖ AES-256-GCM(record) ‖ tag )
          authenticated data = length-prefixed: "GHOSTVAULT v2 record", canonical header, 64-bit record index
last:     a sealed "GHOSTVAULT-END" record (session logs, when closed)
```

Every record is bound to its file and position: editing, reordering or splicing records from another file fails authentication. A last line cut short by a crash is dropped; damage anywhere else counts as tampering and the file is set aside, never overwritten. Logs buffer output for up to a second (or 64 KiB) per record and end with the sealed marker, so truncation is detected when they are decrypted (command palette: *Session logging: decrypt a log*). History has no end marker; the newest commands could be cut off without notice.

GhostLine stores encrypted events in `ghostline/events.sqlite`. SQLite serializes sequence allocation, edits and pruning. Each protected event uses a file-specific key and authenticated sequence number. GhostLine verifies new events before committing the transaction and clears its derived key after use. Lock pauses recording and clears local suggestions. With no configured vault, new commands can be kept in memory only. Older `history.jsonl` and `history.gvrec` files can be imported explicitly and remain on disk afterward.

## Connections

### SSH (`security.sshPolicy`, or per profile: profile → Ciphers → Security policy)

**Key exchange.** Every policy offers post-quantum key exchange ahead of every classical method. The server runs the first method of the client's list that it also supports, so the order decides what a connection gets:

| # | Method | Why here |
|---|---|---|
| 1 | `mlkem768x25519-sha256` | ML-KEM-768 (FIPS 203; NIST IR 8547 recommends this parameter set as the default) with X25519, the most robust classical half. RFC 10042, OpenSSH's default since 10.0, and the method nearly every post-quantum server shares. |
| 2 | `mlkem1024nistp384-sha384` | ML-KEM-1024 with ECDH P-384 (RFC 10042): the strongest hybrid, the CNSA 2.0 pairing; Bitvise, Rebex and libssh servers offer it, OpenSSH does not. |
| 3 | `mlkem768nistp256-sha256` | ML-KEM-768 with P-256 (RFC 10042), for servers limited to NIST curves. |
| 4 | `sntrup761x25519-sha512`, then `sntrup761x25519-sha512@openssh.com` | Streamlined NTRU Prime with X25519 (RFC 9941): the only post-quantum method of OpenSSH 8.9 to 9.8 (Ubuntu 22.04 and 24.04, Debian 12). Not a NIST standard, so after ML-KEM; servers older than OpenSSH 9.9 know only the `@openssh.com` name. |
| 5 | `mlkem1024-sha384` | ML-KEM-1024 alone (an IETF draft that the CNSA 2.0 SSH profile requires): no classical half and an experimental implementation, so after every hybrid. |

Methods the SSH library does not implement are left out (the table under *What this build's SSH library implements* lists them), and post-quantum names the list does not know yet follow the known ones of their kind, still ahead of every classical method.

| Policy | Key exchange | Ciphers / MACs | Host keys |
|---|---|---|---|
| Quantum-safe only | every post-quantum method above, nothing classical | AES-256-GCM, ChaCha20-Poly1305; HMAC-SHA2 ETM | the profile's without `ssh-rsa`, `ssh-dss`, plus the post-quantum hybrids |
| Quantum-safe preferred (default) | every post-quantum hybrid, ticked or not (pure ML-KEM-1024 when ticked), then the profile's classical ones without SHA-1 | without CBC, AES-128/192, SHA-1; AES-256-GCM first | as above |
| Compatible | the profile's ticked algorithms, post-quantum first | the profile's | the profile's |
| Legacy | everything the SSH library supports, post-quantum first, SHA-1 and `group1` last | CBC, HMAC-SHA1 included | `ssh-rsa`, `ssh-dss` included |

New profiles have every post-quantum method ticked. *Quantum-safe preferred* adds the hybrids even to profiles saved before a method existed (their stored lists do not name it); the experimental pure method it offers only when the profile ticks it, so a server whose implementation of that draft differs can be avoided without leaving the policy. Under *Quantum-safe only*, a server without any of these methods is refused with an explanation of what it offers.

**Host keys.** Post-quantum composites come first for a server not yet trusted: `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs, enabled in OpenSSH 10.6), the same signature under the experimental name OpenSSH 10.4 and 10.5 used, then ML-DSA alone (`ssh-mldsa-87`, `-65`, `-44`, when ticked), then `ssh-ed25519`, ECDSA, RSA with SHA-2. A server already trusted (GHOSTSHELL's own known-hosts list, per host, port and key type) keeps its known key type first, so it presents the key it is trusted with and is not asked about again; an RSA key is recorded as `ssh-rsa`, so its SHA-2 signatures count as that type. When a known server presents a key of a type it is not trusted with, the prompt says which types it was trusted with before. Host keys only have to hold during the handshake: traffic recorded today does not depend on them.

**What the connection negotiated.** After the handshake, before any password is asked for, the terminal shows what the server chose: `Post-quantum key exchange: mlkem768x25519-sha256 · host key ssh-ed25519`, or a warning that the key exchange is classical and why (the server supports none of the post-quantum methods offered, or the profile offered none). The tab's toolbar shows a badge (post-quantum, classical key exchange, not reported), and *Connection security…* in the tab's menu lists the policy, key exchange, host key, ciphers, MACs and compression of every hop. This needs an SSH library that reports the negotiated algorithms (`negotiatedAlgorithms()` on the client); one that does not leaves the key exchange "not reported", unless only post-quantum methods were offered (*Quantum-safe only*), in which case it was post-quantum whichever one ran. Settings → Security counts the open SSH tabs by what they negotiated, and Settings → SSH shows what the SSH library implements and whether it reports.

**Every hop.**
- A jump host's connection uses at least the policy of the connection that goes through it (and so on along a chain): a *Quantum-safe only* profile behind a bastion makes the bastion connection *Quantum-safe only* too, and says so.
- Tabs share an open connection only when a new one would be made with the same address, user, proxy, policy and algorithm lists, so a stricter profile never gets a connection negotiated under a weaker policy.
- A proxy command's own connection is outside the policy. With `ssh -W` the bastion hop's key exchange is whatever that `ssh` picks, and Windows' built-in `ssh.exe` (OpenSSH 9.5) has no post-quantum key exchange at all. The connection carried through it still follows the policy end to end, but the bastion login and its destination do not; the terminal, the profile settings and *Connection security…* say so, and a jump host (ProxyJump) keeps the policy on every hop.
- WinSCP makes its own SSH connection, which the policy does not cover; launching it says so.
- SFTP, port forwards, X11, agent forwarding and the remote HUD run as channels inside the negotiated connection.

No policy ever offers a null cipher or MAC (`none`, `clear`), which the SSH library reports alongside the real ones, not even Legacy and not when a profile ticked one. This matters because the server picks the first entry of the client's list it supports, and Tabby stored profile lists alphabetically: with Tabby's defaults ML-KEM came last and AES-128-CTR / HMAC-SHA1 first. The SSH library always adds OpenSSH strict key exchange (the Terrapin fix, CVE-2023-48795) and RFC 8308 extension negotiation. When negotiation fails, the error names what the server offers and the policy to choose.

**What this build's SSH library implements.** The binding is GHOSTSHELL's own build of russh-napi (npm package `russh` 0.2.0-ghostshell.1) on forks of russh 0.65.1 and ssh-key, in `vendor/` (see `src/HACKING.md`), for Windows x64. Settings → SSH shows the same lists at run time.

| | Implemented |
|---|---|
| Post-quantum key exchange | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`. Not `mlkem1024-sha384`, so it is never offered. |
| Post-quantum host keys | `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519@openssh.com`, `ssh-mldsa-87`, `ssh-mldsa-65`, `ssh-mldsa-44` |
| Reports negotiated algorithms | Yes: `negotiatedAlgorithms()` on the client, `negotiatedAlgorithms$` for each rekey |

The binding of the 0.1 releases (npm `russh` 0.1.38, russh 0.63.3) implemented `mlkem768x25519-sha256` only and reported nothing; with it the policies offer just that method and the tabs say the key exchange was not reported.

### HTTPS (`security.tlsPolicy`)

| Policy | Groups | Versions |
|---|---|---|
| Quantum-safe only | every post-quantum group the TLS library accepts, nothing else | TLS 1.3 |
| Quantum-safe preferred (default) | the post-quantum groups, then X25519, P-256, P-384, P-521 | TLS 1.2+ |
| Legacy | as preferred | TLS 1.0+ |
| Compatible | the TLS library's defaults | the TLS library's defaults |

The post-quantum groups, in order: X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 (the hybrids of RFC 10024, in the same order as for SSH), then ML-KEM-1024 alone; each is offered only if the TLS library accepts it. Electron 43's BoringSSL accepts X25519MLKEM768 and MLKEM1024 but neither SecP384r1MLKEM1024 nor SecP256r1MLKEM768, so in this build *preferred* offers `X25519MLKEM768:MLKEM1024:X25519:P-256:P-384:P-521` and *only* `X25519MLKEM768:MLKEM1024`. Its ClientHello carries key shares for X25519MLKEM768 and X25519 under *preferred* (a classical server needs no extra round trip) and for X25519MLKEM768 alone under *only*. The pre-standard `X25519Kyber768Draft00`, which BoringSSL still accepts, is never offered. Under *only*, a TLS library with no post-quantum group makes Node TLS connections fail rather than fall back. *Compatible* means BoringSSL's own defaults, which in Electron 43 are classical only: X25519, P-256 and P-384.

The Node TLS policy applies to requests made through Node HTTPS by desktop modules, and TUF metadata requests on builds with a configured feed. Changes take effect on subsequent connections. While an encrypted configuration is locked, the main process reads the last applied policy from `startup-settings.json`. Settings → Security shows the active policy. Settings sync and Electron updater downloads use Chromium's TLS settings. GHOSTSHELL does not observe their negotiated groups. The unsigned preview uses manual downloads.

## Threat model

**Defends against**
- Theft of `config.yaml`, backups or synced copies: offline guessing costs one Argon2id run (64 or 256 MiB) per guess.
- Recording traffic or files today to decrypt them with a future quantum computer ("harvest now, decrypt later"): hybrid ML-KEM for key slots and bundles; post-quantum key exchange for SSH and TLS whenever the server supports a post-quantum method GHOSTSHELL offers; AES-256 everywhere data is stored.
- Modification of the vault, history or logs: authenticated encryption with header and position binding.
- Someone using an unattended, unlocked session to add a recovery kit or escrow key, or to take over the passphrase: re-confirmation.
- An attacker on the network forcing classical key exchange: the server signs the exchange hash, which covers both sides' algorithm lists, so stripping the post-quantum methods takes the server's host key, a forged host-key signature in real time, or the user accepting an unknown key.
- Silent fallback: a connection that ends up classical says so in the terminal and its tab.

**Does not defend against**
- Classical key exchange with a server that has no post-quantum method in common, under every policy except *Quantum-safe only* (it is shown, not prevented).
- Malware running as the user, which can read process memory while the vault is unlocked or capture the passphrase as it is typed.
- Bundled plugins and any explicitly enabled [desktop compatibility modules](DESKTOP-PLUGINS.md) run in the privileged workbench. Opt-in session extensions use the narrower audited worker interface described in the [session extension guide](SESSION-EXTENSIONS.md).
- Weak passphrases: Argon2id makes guessing expensive, not impossible.
- Rolling the vault file back to an older valid copy (there is no trusted counter to compare the generation with).
- Metadata: file names, sizes, timestamps, record counts, slot labels and fingerprints, KDF parameters.
- A quantum-capable attacker actively impersonating an SSH server or user at connection time, unless both sides use ML-DSA keys: host and user authentication are classical with classical keys, which nearly every server has today. Post-quantum SSH signatures are still IETF drafts (OpenSSH 10.6 enables `ssh-mldsa44-ed25519`).
- Connections GHOSTSHELL does not make itself: a proxy command's own connection, WinSCP, RDP (the system client), container tools.

## Limits and honest notes

- ML-KEM and ML-DSA come from `@noble/post-quantum` 0.7.1, pure TypeScript that passes the NIST test vectors but has not been independently audited and does not claim constant-time execution. Argon2id comes from `@noble/hashes` 2.4.0, whose independent audit left argon2 out. The classical halves run in BoringSSL; the hybrid construction keeps a weakness in one half from exposing keys.
- Passphrases pass through JavaScript strings, which cannot be wiped. The master key and keys derived from it are held in buffers and zero-filled when no longer needed, but the identity secret keys and keyring keys are strings while the vault is unlocked and stay in memory after it locks, until the garbage collector reuses it.
- A routine passphrase change retains the identity and file keys. Use the compromise replacement workflow when an attacker may have recovered those keys. Anyone who acquired historical snapshots, logs or bundles and the corresponding old keys can continue opening those copies.
- Without an SSH library that reports negotiated algorithms, *Quantum-safe preferred* cannot tell which key exchange the server chose; *Quantum-safe only* guarantees a post-quantum one.
- TLS 1.3 cipher suites cannot be restricted with BoringSSL: the server picks AES-256-GCM, ChaCha20-Poly1305 or AES-128-GCM.
- SSH checks the host identity for each hop before it looks up a saved password for that hop. A locked vault may ask for its passphrase during authentication. If the destination fails its trust check, a verified bastion may already have authenticated.

## Verification

The packaged Windows x64 SSH binding completed three pinned exchanges against an independent Win32-OpenSSH 10.4 server. Fourteen two-hop cases exercised the packaged desktop with simulated peers, including expired certificates, wrong principals, revoked serials, overlapping CAs and changed keys. GHOSTSHELL evaluates a host certificate and its issuing CA on each hop before releasing that hop's credentials. Representative network appliance coverage and an independent review of the cryptography remain outstanding.

### Historical 0.2.0 verification

GHOSTSHELL 0.2.0, 2026-11-12, Windows 11, Node 24.22.2 (OpenSSL 3.5.9) and the dev Electron 43.7.0 binary (BoringSSL):

- Unit tests (`yarn run test:unit`): GhostVault primitives, KDF limits, hybrid KEM and signatures, container tamper detection, passphrase change, rotation, escrow ownership and revocation, Tabby v1 read and write, bundles, record files; SSH policies (key exchange order under all four, host key order with known types, jump-host floors, connection sharing, proxy-command warning), negotiation messages, and the reading and reporting of negotiated algorithms; encrypted session logs end to end.
- SSH negotiation, over 127.0.0.1 only (`ghostshell-ssh/test/kexNegotiation.test.ts`), with both the 0.1 binding and the 0.2.0-ghostshell.1 build: the binding connected to a scripted server that sends a chosen KEXINIT and records the client's KEXINIT and first key exchange message. Under every policy the lists on the wire were exactly the policy's, followed by the library's strict-KEX and extension markers; *Quantum-safe only* was refused by a classical-only server with the explanation; *preferred* started ML-KEM-768 + X25519 with a server offering it and fell back to curve25519 with one that offered nothing post-quantum. Servers offering only sntrup761 (either name), only ML-KEM-1024 + P-384 or only ML-KEM-768 + P-256 got that method from the 0.2.0 build, and curve25519 or ECDH from the 0.1 binding.
- SSH handshakes, over 127.0.0.1 only (`ghostshell-ssh/test/pqTestServer.test.ts`): the 0.2.0-ghostshell.1 binding against `vendor/pq-testserver` with throwaway ML-DSA host keys, through password authentication and with an ML-DSA-44 + Ed25519 user key loaded the way the app loads key files. The binding reported `mlkem768x25519-sha256` under *preferred* and *only*, and each of the five post-quantum methods when it was the only one offered; the app described each as post-quantum, a curve25519 connection as classical with the warning, and pointed out SHA-1 key exchange, CBC and HMAC-SHA1. A server seen for the first time presented its `ssh-mldsa44-ed25519` key; one trusted with `ssh-mldsa-87` kept presenting that. Both ends run the same russh fork, so this is not interoperability with OpenSSH or other servers.
- TLS, over 127.0.0.1 only (`app/test/tlsPolicy.test.mjs`, under Node and under `ELECTRON_RUN_AS_NODE=1` with the dev Electron binary): the groups and key shares in the ClientHello under each policy as listed above; *preferred* reached servers limited to X25519MLKEM768, to each other accepted post-quantum group, to X25519, and to TLS 1.2; *only* refused X25519-only and TLS 1.2 servers; *Legacy* reached a TLS 1.0 server under BoringSSL; switching policies restored the defaults.
- Not re-run for 0.2.0, as reported for 0.1.0 (2026-11-05): the vault flows in the running app through the Playwright driver (migration from a Tabby v1 vault, recovery kit, escrow both ways, bundle round trip, rotation, passphrase change, revocation, re-confirmation, lock on a system-lock signal, Tabby export and import), and Node HTTPS and Chromium negotiating X25519MLKEM768 with `pq.cloudflareresearch.com`.
- Not tested here: the running app (the terminal lines, toolbar badge and *Connection security…* are covered only through the code that produces them); post-quantum key exchange with servers other than the vendored test server, such as OpenSSH; the HTTPS policy in the running app after unlocking an encrypted configuration.

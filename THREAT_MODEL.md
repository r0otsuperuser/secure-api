# Threat Model

Status: **draft, updated as each feature is built.** Rows marked `TODO(you)` are meant to be completed by the author.

## 1. Scope

A zero-knowledge sync server for a personal password manager. Clients (a C command-line tool today, an Android app later) encrypt every credential with libsodium before upload. The server stores opaque blobs and never sees the master password, the encryption key, or any plaintext.

## 2. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Vault contents (sites, usernames, passwords) | Confidentiality is the whole point of the product | Client only, in plaintext. Server holds ciphertext |
| Master password and `enc_key` | Decrypt the vault | Client memory only. **Never sent to the server** |
| `auth_key` | Acts as the server-side credential. Anyone holding it can log in | Derived on the client. Server stores only an Argon2id hash |
| Vault integrity and availability | A lost or corrupted vault locks the owner out of every account | Server database + client backups |
| Account metadata (email, KDF parameters) | Enables enumeration and targeting | Server database |

## 3. Trust boundaries

1. **Client device**: trusted. Holds all keys. If it is compromised, this design cannot protect the vault.
2. **Network**: untrusted. TLS is required in any deployment.
3. **API server**: semi-trusted. It must be unable to read the vault even if fully compromised (but could still delete, withhold, or replay data).
4. **Database**: same trust level as the server.
5. **Source repository and CI**: part of the supply chain. A leaked secret or a poisoned dependency affects every deployment.

## 4. Assumptions

- The attacker may have the complete source code, so security cannot rely on keeping the design secret.
- The master password is strong. The server cannot enforce this, because it never sees the password.
- The client enforces its own minimum KDF parameters and does not trust the values the server returns.

## 5. Threats (STRIDE)

| # | Category | Threat | Mitigation | Status |
|---|---|---|---|---|
| 1 | Spoofing | Brute force or credential stuffing on login | Argon2id on both client and server, rate limiting | Hashing: done. Rate limiting: planned |
| 2 | Spoofing | Forged or tampered session tokens | Fixed algorithm, short expiry, signature check | Planned (login step) |
| 3 | Spoofing | Registering with a weak or malformed KDF configuration | Server rejects parameters outside a sane range and unknown algorithms | Done, tested |
| 4 | Tampering | Client sets server-owned fields (`role`, `owner_id`, `version`, `id`) | Input schemas omit them. Objects are built field by field | Done, tested |
| 5 | Tampering | Server swaps ciphertext between two items of the same user | Not prevented: `crypto_secretbox` has no associated data | **Known gap.** Fix idea: bind the item id into the plaintext or move to an AEAD with associated data |
| 6 | Repudiation | No record of security-relevant events | Structured security log without secrets | Planned |
| 7 | Info disclosure | IDOR: reading another user's items | Owner filter inside the SQL query, `404` for foreign items | Done, tested |
| 8 | Info disclosure | Database leak | Only ciphertext and an Argon2id hash of `auth_key`. No `enc_key` anywhere | Done (see test for hash storage) |
| 9 | Info disclosure | User enumeration through login errors or timing | Generic errors, equal work for unknown users | Planned. Registration returns `409` for duplicates: **accepted risk**, mitigated by equal timing and rate limiting |
| 10 | Info disclosure | Secrets committed to the repository | `.gitignore`, Gitleaks pre-commit hook | Done |
| 11 | Denial of service | Oversized payloads and decoding abuse | Length limit checked before decoding, size limits derived from the client format | Done, tested |
| 12 | Denial of service | Unbounded accounts or items per user | TODO(you): decide limits and where to enforce them | Open |
| 13 | Elevation of privilege | Self-registering as admin | `role` is never read from the client | Done, tested |
| 14 | Elevation of privilege | Admin routes reachable by normal users | TODO(you): which role check, and where? | Open |

## 6. Residual risks (accepted or out of scope)

- **Rollback:** a malicious server can return older versions of items. Hard to prevent without extra client-side state.
- **Metadata:** the server sees how many items exist, their sizes, and access times, but not site names, which live inside the ciphertext.
- **Availability:** a malicious or failing server can delete or withhold the vault. Mitigation is client-side backups.
- **KDF downgrade by a malicious server:** mitigated on the client by enforcing minimum parameters. TODO(you): note where this will be implemented.
- **Compromised client device:** out of scope.

## 7. Open questions

- TODO(you): who may register on a public instance? Open registration on a personal server enlarges the attack surface.
- TODO(you): how will the first deployment be exposed (public internet, or a private network such as a VPN)?

# Stored digests and ciphertexts

Every hash or encrypted value the package stores names its algorithm and its format version, so a later algorithm or key change needs no table migration and values written before the change keep working during the transition. A reader that meets a version it does not know fails closed. This page lists each stored value, how it is read side by side with its legacy forms, and how to rotate it.

## Logout replay keys (`oidc_logout_revocations.replay_key`)

| Format | Value | Written by |
| --- | --- | --- |
| current | `v2:jti:sha256:<64 hex>` for a signed back-channel token's `jti`; `v2:sid:sha256:<64 hex>` for a front-channel `sid` | this release |
| legacy | `<64 hex>`: bare SHA-256 of the `jti` | beta.9 and earlier |
| legacy | `front:<56 hex>`: SHA-224 of the `sid` | beta.9 and earlier |

The column is `VARCHAR(255)`; the current form takes 78 characters, so a tagged SHA-512 (142) fits. `SessionRevocationService::replayKeys()` computes the current key and every legacy key of a logout. The current key is claimed through the unique (`issuer`, `replay_key`) index; in the same transaction, a row under any legacy key counts as the same claim. A signed token is refused as a replay (BCL §2.6) even when erasure cleared the row's raw `jti`, and a repeated front-channel notice is acknowledged without a second row (FCL §2). An expired legacy front-channel row is replaced by a current one.

A signed token is also refused while the table holds an active revocation whose raw `jti` was erased and whose replay key is in a version this release cannot compute (`v3:…` or later, left by a newer release): that row may be this very token, so the reader fails closed instead of treating it as a miss. A front-channel key only makes a repeated notice idempotent; erasure removes it with the `sid`, and a later notice for that `sid` only revokes it again.

## Logout event session digest

`OidcLogoutReceivedEvent::$sessionIdHash` is `v1:sha256:<64 hex>` over the IdP's `sid`, or `null` when the logout has no `sid`. If you persist it in an activity log, store the complete value in a field with room for longer digest names and outputs. Earlier betas emitted bare SHA-256 hex. Consumers that correlate across this upgrade can interpret that older value as SHA-256.

## Last login signature algorithm

`user_identities.last_id_token_alg` is nullable `TEXT` and stores the JWT `alg` header of the validated ID token. The column has room for longer algorithm names. The JWT validator's algorithm policy determines which tokens the package accepts. See [the crypto inventory](./cryptography.md).

## Rolling out a format change

This release writes only the current forms and reads every form listed on this page. Two rules follow:

- **1.0 pre-releases (this change):** deploy every instance at once and never roll back across this release. A previous beta cannot read the new rows or sessions: its `replay_key` column is too short for the tagged keys, it would miss a replay whose raw `jti` was erased, and it ends every session already written as `format_version` 3.
- **After 1.0:** a new format rolls out reader first. Release N reads the new form and still writes the current one; release N+1 writes the new form once no instance of an earlier release runs. Rolling back from N+1 to N is safe, and a rollback further back is not supported. A reader that meets a form newer than it knows fails closed: it refuses the signed token (above) or ends the session (below).

**Rotating the digest:** add the new form to `replayKeys()` as a key the release reads (release N), make it the first key written (release N+1), and keep the old form among the read keys until every row that can hold it has expired: `oidc.backchannel_logout.max_retention_seconds` after the last deploy that wrote it, or once the rows are pruned (`oidc:prune-logout-revocations`).

## Session `id_token` (`oidc.identity`, `oidc.pending_identity`)

| `format_version` | `id_token` | Read |
| --- | --- | --- |
| 3 (current) | Laravel encrypter payload (`Crypt::encryptString`), with `id_token_cipher` naming the cipher (`aes-256-cbc`, …) | only while `id_token_cipher` equals `app.cipher` |
| 2 (beta.7 to beta.9) | the same payload without the cipher name | with the configured cipher |
| 1 (beta.6 and earlier, or no version) | the raw JWT | as is |

Versions 1 and 2 are rewritten as version 3 the first time they are read. Any other version (an explicit `null` included; only an absent field means version 1), a missing or different cipher, or a payload that does not decrypt reads as no identity, and the session middleware ends the session (fail closed).

**Rotating `APP_KEY`:** move the old key to `APP_PREVIOUS_KEYS`; sessions keep reading and are re-encrypted with the new key on their next write. Without the previous key every SSO session ends.

**Changing `app.cipher`:** every SSO session ends at its next request, because Laravel's payload does not say which cipher wrote it and the package does not decrypt with a cipher other than `app.cipher`. This is a rare, deliberate operator action; users sign in through SSO again.

## Cache keys

| Key | Value | Rotation |
| --- | --- | --- |
| `oidc:v1:state:<hex>` | SHA-256 of issuer, LF, `state` | Pinned. The atomic add makes a `state` single-use, so a new digest must claim the v1 key too until every pending login of the old release is past `PENDING_LOGIN_SECONDS` (600 s). |
| `oidc:v1:revoked-sid:<hex>`, `oidc:v1:revoked-sub:<hex>` | SHA-256 of issuer, `|`, value | A new version only misses the cache; the table answers. |
| `oidc:v1:discovery:<hex>`, `oidc:v1:jwks:<hex>` | SHA-256 of the cache identity or JWKS URL | A new version fetches again. The suffixes `:failure` and `:pause` hold the pause after a failed read. |
| `oidc:v1:backchannel-logout:<hex>` | SHA-256 of the client IP (rejection rate limit) | A new version starts a new one-minute counter. |

None of these uses a key or pepper, so there is no secret to rotate.

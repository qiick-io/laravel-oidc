# Stored digests and ciphertexts

Every hash or encrypted value the package stores names its algorithm and its format version, so a later algorithm or key change needs no table migration and values written before the change keep working during the transition. A reader that meets a version it does not know fails closed. This page lists each stored value, how it is read side by side with its legacy forms, and how to rotate it.

## Logout replay keys (`oidc_logout_revocations.replay_key`)

| Format | Value | Written by |
| --- | --- | --- |
| current | `v2:jti:sha256:<64 hex>` for a signed back-channel token's `jti`; `v2:sid:sha256:<64 hex>` for a front-channel `sid` | this release |
| legacy | `<64 hex>`: bare SHA-256 of the `jti` | beta.9 and earlier |
| legacy | `front:<56 hex>`: SHA-224 of the `sid` | beta.9 and earlier |

The column is `VARCHAR(255)`; the current form takes 78 characters, so a tagged SHA-512 (142) fits. `SessionRevocationService::replayKeys()` computes the current key and every legacy key of a logout. The current key is claimed through the unique (`issuer`, `replay_key`) index; in the same transaction, a row under any legacy key counts as the same claim. A signed token is refused as a replay (BCL §2.6) even when erasure cleared the row's raw `jti`, and a repeated front-channel notice is acknowledged without a second row (FCL §2). An expired legacy front-channel row is replaced by a current one.

A mixed fleet during a rolling deploy stays safe: an old and a new server that both receive one signed token also collide on the unique (`issuer`, `jti`) index, and two rows for one front-channel `sid` only revoke the same session twice.

**Rotating the digest:** add the new form first in `replayKeys()` (`v3:…`), keep the current one as the first legacy key, and keep each legacy key until every row that can hold it has expired: `oidc.backchannel_logout.max_retention_seconds` after the last deploy that wrote it, or after the rows are pruned (`oidc:prune-logout-revocations`). A rollback to a release that does not know a newer form loses the replay check for rows written in that form unless their raw `jti` is still stored, so never roll back across a digest change inside that window.

## Session `id_token` (`oidc.identity`, `oidc.pending_identity`)

| `format_version` | `id_token` | Read |
| --- | --- | --- |
| 3 (current) | Laravel encrypter payload (`Crypt::encryptString`), with `id_token_cipher` naming the cipher (`aes-256-cbc`, …) | only while `id_token_cipher` equals `app.cipher` |
| 2 (beta.7 to beta.9) | the same payload without the cipher name | with the configured cipher |
| 1 (beta.6 and earlier, or no version) | the raw JWT | as is |

Versions 1 and 2 are rewritten as version 3 the first time they are read. Any other version, a missing or different cipher, or a payload that does not decrypt reads as no identity, and the session middleware ends the session (fail closed).

**Rotating `APP_KEY`:** move the old key to `APP_PREVIOUS_KEYS`; sessions keep reading and are re-encrypted with the new key on their next write. Without the previous key every SSO session ends.

**Changing `app.cipher`:** every SSO session ends at its next request, because Laravel's payload does not say which cipher wrote it and the package does not decrypt with a cipher other than `app.cipher`. This is a rare, deliberate operator action; users sign in through SSO again.

## Cache keys

| Key | Value | Rotation |
| --- | --- | --- |
| `oidc:v1:state:<hex>` | SHA-256 of issuer, LF, `state` | Pinned. The atomic add makes a `state` single-use, so a new digest must claim the v1 key too until every pending login of the old release is past `PENDING_LOGIN_SECONDS` (600 s). |
| `oidc:v1:revoked-sid:<hex>`, `oidc:v1:revoked-sub:<hex>` | SHA-256 of issuer, `|`, value | A new version only misses the cache; the table answers. |
| `oidc:v1:discovery:<hex>`, `oidc:v1:jwks:<hex>` | SHA-256 of the cache identity or JWKS URL | A new version fetches again. |
| `oidc:v1:backchannel-logout:<hex>` | SHA-256 of the client IP (rejection rate limit) | A new version starts a new one-minute counter. |

None of these uses a key or pepper, so there is no secret to rotate.

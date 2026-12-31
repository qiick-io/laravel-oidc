# Upgrading

What an app has to do for each pre-release, newest first. The [CHANGELOG](./CHANGELOG.md) lists every change; this page says what to act on. The public API that `1.0.0` freezes is in [`docs/public-api.md`](./docs/public-api.md).

## Unreleased

## 1.0.0-rc.14 (from 1.0.0-rc.13)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No config change or database migration is required for this upgrade.

- **Client secret property removed.** `ProviderConfigurationData::$clientSecret`, deprecated in `1.0.0-rc.13`, is gone. Replace every read of `$configuration->clientSecret` with `$configuration->clientSecret()`, and `isset($configuration->clientSecret)` with `$configuration->clientSecret() !== null` (or `! $configuration->isPublicClient()` when an empty secret also means a public client). The old read now raises PHP's undefined-property warning and returns `null`, so search your code before you upgrade.
- **Recording outgoing HTTP requests.** If your app records outgoing HTTP requests (Telescope's HTTP client watcher, a debug bar or an APM agent), exclude the IdP host or redact headers and bodies: the token and userinfo calls carry the client secret and the tokens. See the threat model in the README.

## 1.0.0-rc.13 (from 1.0.0-rc.12)

**Before you deploy**, flush any cache or queue that may still hold a `ProviderConfigurationData` instance from an earlier release: change the cache key or empty the store, and drain workers so no job deserializes an old payload. An entry written before this release keeps the client secret in clear; `unserialize()` on that payload throws `LogicException` and the secret can still appear in your stack trace when `zend.exception_ignore_args` is off.

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No config change or database migration is required for this upgrade.

- **Client secret of a provider configuration.** **`ProviderConfigurationData` no longer exposes the client secret as a public property.** Replace reads of `$clientSecret` with **`clientSecret()`**. The deprecated property still answers for the rest of the 1.0.0 release candidates, raises `E_USER_DEPRECATED`, and is removed in `1.0.0`. The constructor does not change. `dump()`, `dd()`, `var_dump()`, `print_r()`, `var_export()`, array casts and log context of the object no longer show the secret, and neither do stack trace frames that receive the object. **`serialize()` and `unserialize()` of the object now throw `LogicException`**, also when the payload was written by an earlier release.
- **Cached provider configurations.** If your app caches a `ProviderConfigurationData` object, or puts one in a queued job, drop those entries before you deploy, as in the paragraph above. Cache the app's own settings instead and build the object after reading them.
- **Session id_token.** The id_token remembered for the SSO session is protected the same way. It no longer appears in a stack trace when the session cannot be encrypted.

## 1.0.0-rc.12 (from 1.0.0-rc.11)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No config change or database migration is required for this upgrade.

- **Custom DNS in OIDC tests.** Move custom IdP DNS fixtures to `FakeIdentityProvider::fake(hostResolver: $resolver)`, where `$resolver` implements `Qiick\Outbound\Contracts\HostResolverContract`. Remove the test's private container binding. The transport applies its usual destination checks to the supplied answers. Existing calls to the fake keep their default DNS answer. Run tests that use the fake with `APP_ENV=testing`. See [testing OIDC integrations](./docs/public-api.md#testing-oidc-integrations).
- **Pending SSO identity promotion.** Replace session payload comparisons with `SsoLoginAuthorizationService::hasPromotedPendingSsoIdentity($guard, $user)` after the login call, using the same guard and user. This reports the latest login on that guard during the current request. An allowed local login outside SSO-only mode can also promote a pending identity. Apply your app's second-factor checks separately. Read the resulting issuer, subject and validated provider auth time with `StepUpAuthenticationService::ssoSessionIdentity()`. Use `hasSsoSessionState()` when deciding whether to withhold local-password assurance. See [SSO session inspection](./docs/public-api.md#sso-session-inspection).

## 1.0.0-rc.11 (from 1.0.0-rc.10)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No config change or database migration is required for this upgrade.

- **SSO session inspection.** Apps that need to inspect SSO during second-factor sign-in can use `StepUpAuthenticationService::hasPendingSsoSession()`. Use `hasSsoSessionState()` when deciding whether to withhold local-password assurance. It includes the unreadable marker left when the app consumes an expired challenge. A `false` result still requires the app to verify the password before granting that assurance.
- **Account and freshness checks.** `StepUpAuthenticationService::ssoSessionIdentity()` returns a readable, completed SSO identity as `SsoSessionIdentityData`. Match its `issuer` and `subject` to the linked account and use the validated provider `authTime` when your app requires recent authentication. `authenticatedAt` records when OIDC handled the callback. See the [public API reference](./docs/public-api.md#sso-session-inspection).

## 1.0.0-rc.10 (from 1.0.0-rc.9)

Run `composer update qiick/laravel-oidc qiick/laravel-outbound --with-all-dependencies`, then `php artisan oidc:check`.

- **Outbound 1.0.0-rc.7 or later.** Raise any root constraint that pins Outbound below rc.7. This version fixes [GHSA-m74w-v24f-9vjr](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-m74w-v24f-9vjr). Follow the [Outbound upgrade notes](https://github.com/qiick-io/laravel-outbound/releases/tag/v1.0.0-rc.7) and run its new migration.

- **Back-channel logout after key rotation.** Above the rejection limit, a logout can still fetch signing keys with cached discovery and a positive `oidc.cache.jwks_refetch_cooldown_seconds`. This keeps a shared rejection budget from preventing verification after the provider rotates its keys. Keep the cooldown enabled and check [trusted proxy setup](./README.md#back-channel-logout) if you deploy behind a load balancer.
- **Email-based linking and provisioning.** First-time email matching requires an ASCII mailbox name (the part before `@`). This keeps Unicode case mapping from changing which mailbox the provider verified. Use an ASCII mailbox name for email-based linking or provisioning. Internationalised domains and existing issuer and subject links keep working.
- **Authenticated identity tokens.** Replace reads of `AuthenticatedIdentityData::$idToken` and `$accessToken` with `idToken()` and `accessToken()` where your app needs a raw token during the request. This keeps credentials out of casts, JSON and log formatting. JSON and native PHP debug output contain selected metadata. PHP serialization and restoration throw `LogicException`. For a queue or cache, copy just the fields the consumer needs, such as a local user ID.

## 1.0.0-rc.9 (from 1.0.0-rc.8)

- **Outbound 1.0.0-rc.6 or later.** The package now requires `qiick/laravel-outbound:^1.0.0-rc.6`, which includes the fix for [GHSA-rhg7-5ff2-679h](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-rhg7-5ff2-679h). Raise any root constraint that pins Outbound below rc.6, run `composer update qiick/laravel-oidc qiick/laravel-outbound --with-all-dependencies` and follow Outbound's upgrade notes.
- **Nothing else changes in the code.** This release has no change to the package's PHP code, its config keys or its tables. The other entries correct the README.
- **Check the hosts your app answers on.** If `oidc.redirect_uri` is unset, the redirect URI follows the host of the request. In production, limit the accepted hosts with Laravel's `TrustHosts` middleware or the web server, or set `oidc.redirect_uri` (see the [threat model](./README.md#threat-model)).

## 1.0.0-rc.8 (from 1.0.0-rc.7)

Before you update, delete `remember` from `config/oidc.php` and from any code that sets `oidc.remember`. If your app has its own `SecondFactorChallengeContract`, change its signature as described below. Clear the configuration cache with `php artisan config:clear` too, because a cache built with rc.7 holds the key even if your app never set it. Then run `composer update qiick/laravel-oidc` and `php artisan oidc:check`, and rebuild the configuration cache. No database migration is required.

- **`oidc.remember` is removed.** An SSO login never sets the remember-me cookie. The IdP cannot end a session that this cookie restored, and a logout token without `sub` leaves the cookie valid. A config that still has the key stops the boot, whatever its value: `oidc.remember was removed`. If only an old configuration cache causes this, delete `bootstrap/cache/config.php`. "Remember me" on local logins stays.
- **If `oidc.remember` was on,** the cookies already set stay valid until they expire (400 days by default). End them once by setting `remember_token` to `null` for every user that has a row in `user_identities`. This also ends the "remember me" of their local logins. Open sessions that such a cookie restored last until they expire.
- **`SecondFactorChallengeContract::challenge()` has no `$shouldRemember` parameter any more.** An app class that still requires it stops with a PHP fatal error (`must be compatible with`) when it is loaded. Remove the parameter from your class and from calls to `FortifySecondFactorChallengeService::challenge()`. To change your class before the update, write `bool $shouldRemember = false`: that signature works with rc.7 and rc.8, and you can remove it later. Never set a remember-me cookie in your own challenge.
- **Role mapping logs a missing claim.** When the login has no readable `oidc.roles.claim`, the assigned roles stay as before, and one warning now names the configured claim. If you see it at every login, check the scopes and the claim name. If your IdP leaves the claim out for a user who has no roles, remove the last role in the app.
- **Turning SSO off.** Every user who signed in through SSO is now signed out on their next request once SSO is off, including the administrator who turned it off. Say so next to the switch in your settings page. A test that puts an SSO identity in the session must also turn SSO on. The hourly `oidc:prune-logout-revocations` now also runs while SSO is off.
- **Post-logout redirect URI.** `oidc.post_logout_redirect_uri` must be an absolute http or https URL, the one registered at the IdP. For any other value `oidc:check` fails, and the logout request leaves it out, so the user stays on the IdP's page. Leave it `null` to use the package route.
- **Other middleware groups with a session.** `oidc:check` and `oidc:configure` warn when a group such as `api` with Sanctum's `statefulApi()` lacks `EnsureOidcSessionIsActiveMiddleware`. A user the IdP signed out stays signed in there. Add the middleware directly after `StartSession`, or for `statefulApi()` as the README describes under "Back-channel logout".
- **Internationalised email domains.** Auto-link and provisioning now accept an address such as `anna@müller.example`, which they refused before. A new user is stored with the ASCII form of the domain, `anna@xn--mller-kva.example`. If your app compares or displays such addresses, expect that form. Existing local accounts and `oidc.allowed_domains` match in either spelling.

## 1.0.0-rc.7 (from 1.0.0-rc.6)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No database migration is required.

- **SSO-only mode (GHSA-hwx7-v8mf-mw76).** `Auth::attempt()` and `Auth::validate()` now return `false` for a user who must use SSO, where they threw a `ValidationException` after a correct password. Every refused local login shows Laravel's `auth.failed` message instead of "Password sign-in is disabled. Use single sign-on.". Update tests and translations that expect the old message, and say on the login page itself that SSO is required. If your app checks passwords in its own code, such as `Fortify::authenticateUsing()`, return `null` when `SsoOnlyModeService::canUseLocalLogin($user)` is false. Never answer with a message of its own there. The package registers its own `eloquent` user provider, a subclass of Laravel's. If your app registers its own user provider, `Auth::attempt()` is covered too, but `Auth::validate()` throws a `ValidationException` for a correct password of such a user: catch it and answer as for `false`.
- **Identity provider outages (GHSA-pfhw-348h-hx4w).** After a failed read of discovery or the signing keys, logins and logouts that need them fail at once for 5 to 30 seconds before the package asks again. Keep `oidc.cache.jwks_refetch_cooldown_seconds` above 0, because 0 switches this pause off. Discovery and keys now time out after 5 seconds even if `oidc.http.timeout_seconds` is higher.
- **Back-channel logout.** A sender over `oidc.backchannel_logout.rejected_requests_per_minute` gets 429 also for a valid token while discovery or the keys are not cached. Behind a reverse proxy, configure `TrustProxies`, or all senders share one limit. The `error_description` for a failed IdP request is now `The logout_token could not be checked.`; the cause is in the log.

## 1.0.0-rc.6 (from 1.0.0-rc.5)

Correct these settings before you update. A wrong value in the first two stops the boot, also with SSO off:

- `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` must be paths on this app with one leading slash, such as `/dashboard`. An absolute or protocol-relative URL, a path without the slash and an empty value are refused. A wrong value set later at runtime is replaced by the default with a warning. Use `route('dashboard', absolute: false)` there.
- `oidc.id_token.leeway_seconds` must be from 0 to 300. A larger value set at runtime counts as 300.
- `session.lifetime` must be a whole number of minutes, and the cache store that OIDC uses must exist in `config/cache.php`. A wrong value stops the boot when `oidc.enabled` is on.

Then run `composer update qiick/laravel-oidc` and `php artisan oidc:check`, and rebuild the configuration cache. No database migration is required.

- **Auto-linking needs a verified local email (GHSA-mx9r-g2h5-v4qc).** This now applies to every user model, not only to models that implement `MustVerifyEmail`. If your users have no `email_verified_at`, SSO no longer links to their accounts: the login is refused with `local_email_not_verified`, and no second account is created. Existing links keep working. Before you update, let these people verify their address, or link them with `oidc:import-legacy-subjects`. Do not fill `email_verified_at` for all users at once: that brings the problem back. After the update, review the rows of `user_identities` with `link_method = 'auto_link_email'` whose user has no `email_verified_at`. Auto-linking is off by default.
- **Session driver.** `oidc:configure`, and `oidc:check` while SSO is on, now fail for the `cookie` session driver, which cannot hold an SSO session. Set `SESSION_DRIVER` to `database`, `redis` or `file`. `oidc:configure` also warns when no route matches `oidc.login_url`.
- **Published migrations.** `vendor:publish --tag=oidc-migrations` now keeps the package's file names. If your app ran the dated copies of an earlier release, keep them and do not publish again. If those copies are still pending, delete them and publish again.
- **Session check order.** `EnsureOidcSessionIsActiveMiddleware` now runs directly after `StartSession` in the `web` group. If you add it to another middleware group, place it directly after `StartSession` there too, before your own middleware that reads the user.
- **Back-channel logout.** `logout_token` is read from the request body only. A logout that cannot be stored because the database is unavailable answers 400 instead of 500, so update monitoring that expects the 500. On SQLite, use the connection settings that the README lists.
- **Scopes and token claims.** `openid` is always requested, also when your own provider repository leaves it out. An `id_token` whose `sid` is longer than 255 characters is refused at login.
- **Local logout.** `RpInitiatedLogoutService::endSessionUrl()` now also returns `null` when a custom provider repository cannot build its settings. Complete the local logout in that case.
- **Role map.** A numeric IdP role such as `'1001'` can now be a key of `oidc.roles.map`. Give every entry its key.
- **Removed.** The undocumented query scope `OidcLogoutRevocation::attributableTo()` is gone. Use `OidcEraser` to erase a person's logout records.

## 1.0.0-rc.5 (from 1.0.0-rc.4)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. The upgrade requires no database migration.

- If you use auto-linking, verify the local email for models that implement Laravel's `MustVerifyEmail` and resolve duplicate case variants. With the default email verification policy, the provider must verify the address it supplies. When JIT is allowed with an explicitly unverified address, the local address stays unverified.
- Configure `oidc.roles.organisation` when mapping the `orgs` claim, or select a flat role claim. A dotted claim name can be used as an exact key.
- Verify that the token endpoint returns `token_type: Bearer` (case-insensitive). Keep a positive `oidc.cache.jwks_refetch_cooldown_seconds` to limit refresh requests after an unknown signing key.
- Restart SSO if the local second-factor challenge exceeds ten minutes. Back-channel logout covers matching sessions even if remember-token rotation fails. The application logs rotation failures, which can leave outstanding remember cookies usable.

## 1.0.0-rc.4 (from 1.0.0-rc.3)

Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`.
No database migration is required.

- When `oidc.redirect_uri` is unset, register the URI of the named `oidc.callback` route at the IdP, including any custom prefix. An explicit `oidc.redirect_uri` keeps precedence.
- `RpInitiatedLogoutService::endSessionUrl()` now returns `null` when provider discovery fails. Complete local logout and redirect to the app's local destination when it returns `null`.
- If a custom provider repository couples `isEnabled()` to credential completeness, bind `SsoSettingsContract` to the administrator's enable switch so `oidc:check` can diagnose an enabled but incomplete setup. Remove stale `oidc.enabled` overrides after binding the application setting.
- For a data-preserving restore from beta.6 or earlier, follow [Upgrading from a beta](#upgrading-from-a-beta), including its duplicate-link check and the public ID backfill where needed.

## 1.0.0-rc.3 (from 1.0.0-rc.2)

This release requires `guzzlehttp/guzzle:^7.19.1 || ^8.8.1` (PKSA-m2sm-vwsc-j9wy). Update it with OIDC:

```sh
composer update qiick/laravel-oidc guzzlehttp/guzzle --with-dependencies
```

Remove or raise any root constraint that pins Guzzle below 7.19.1 on the 7.x line or 8.8.1 on the 8.x line. There are no config or database changes. The back-channel `typ` rule and the other changes since `1.0.0-rc.2` need no action; the sections below cover an app that skipped earlier release candidates.

## 1.0.0-rc.2 and earlier

### phpseclib 4

This update requires `phpseclib/phpseclib:^4.0.4` and
`firebase/php-jwt:^7.3.0`. Remove or update any root constraint that pins
either package below these versions, then update OIDC and its locked
dependencies together. For an app that already requires this OIDC release:

```sh
composer update qiick/laravel-oidc phpseclib/phpseclib firebase/php-jwt --with-all-dependencies
```

If Composer still reports a conflict, run
`composer why-not phpseclib/phpseclib 4.0.4` to identify the blocking package.
Apps that use phpseclib directly must also migrate their imports and calls to
the [4.x API](https://phpseclib.com/docs/intro/migrating). phpseclib 3.0.59
fixes the reported 3.x advisories, but retaining two major versions would add
another crypto backend path to maintain. The 4.x line works with Passport 13.12 or later.
This dependency upgrade needs no OIDC config or database changes.

### SSO switches are application settings

`OIDC_ENABLED`, `OIDC_PROVISION_USERS`, `OIDC_AUTO_LINK`, `OIDC_SSO_ONLY` and `OIDC_FRONTCHANNEL_LOGOUT` are no longer read. The shipped config keeps the keys with their defaults (all `false`), without `env()`.

1. Bind `Qiick\Oidc\Contracts\SsoSettingsContract` in a service provider's `register()` to audited, permission-checked settings in the app's UI. Throw when the store cannot be read, never answer `false`: the package then keeps SSO-only mode enforced (only break-glass accounts sign in locally) and still delivers back-channel and RP-initiated logouts, while SSO login, provisioning, auto-link and front-channel logout stay unavailable until the store answers. The package reads it whenever it builds a login or logout service, and when the back-channel prune schedule runs.
2. Carry each value the environment set into that setting, then remove the variables from every environment. `OIDC_SSO_ONLY` and `OIDC_FRONTCHANNEL_LOGOUT` stop the boot while present, with any value, because ignoring them would fail open. The other three are ignored, so their features are off until the setting turns them on.
3. A published `config/oidc.php` that still reads these variables is not safe to keep. On an uncached boot it stops on `OIDC_SSO_ONLY` or `OIDC_FRONTCHANNEL_LOGOUT`, and while no setting is bound the default repository still sees `OIDC_ENABLED`, `OIDC_PROVISION_USERS` and `OIDC_AUTO_LINK` through it. Replace each `env()` with its literal default.
4. A config cache built before the upgrade still holds the values the old variables resolved to. Rebuild it (`php artisan config:cache`) in the same deploy that binds the setting and removes the variables. If your app binds `SsoSettingsContract`, remove a stale `oidc.enabled = true` override from its published config. When the application setting disables OIDC, `oidc:check` follows that setting and warns about the unused override.
5. An app that constructs `ConfigProviderConfigurationRepository` itself passes the new `settings` argument. Resolving it from the container needs no change.
6. `oidc:configure --write-env` no longer writes `OIDC_ENABLED`. The command checks the setup as if SSO were on, without changing the setting, and now fails when `session.lifetime` exceeds `oidc.backchannel_logout.max_retention_seconds`. The boot-time version of that check still runs only when the config turns SSO on.
7. `oidc:prune-logout-revocations` is scheduled whenever `oidc.backchannel_logout.schedule` is on. It runs only while `isEnabled()` is true at that time.

Update `guzzlehttp/guzzle` with Composer if the app still locks a release below 7.19.1 on the 7.x line or 8.8.1 on the 8.x line.

### Outbound and local IdP hosts

The first release candidate requires `qiick/laravel-outbound:^1.0.0-rc.1`.
Remove `OIDC_ALLOW_PRIVATE_HOSTS` from the environment and any published
`config/oidc.php`, then clear and rebuild the config cache. The upgrade
rejects the old variable during config loading. For local development with a
private or HTTP identity provider, set `oidc.http.allow_private_hosts` to
`true` in local configuration. In deployed environments, use an HTTPS IdP
address that the package's public-address guard can reach.

### Logout token type

The back-channel endpoint accepts a valid `logout_token` with `typ: logout+jwt` or with `typ` omitted (OIDC Back-Channel Logout 1.0 §§2.4 and 4.1). An IdP that supplies another type, including `typ: JWT`, receives `400 invalid_request`. Local sessions then stay active after the user signs out at the IdP.

Known senders of a generic `JWT` type are Keycloak 24 and earlier (25 and later send `logout+jwt`) and possibly Auth0, whose back-channel logout documentation shows `typ: JWT`. Duende IdentityServer and Signaculum send `logout+jwt`.

Before deploying to production, test the new release against your IdP on staging. Do not change the production client's back-channel logout URI for this check: while it points elsewhere, users who sign out at the IdP keep their app sessions.

1. Deploy the new release to a staging app that has its own client at the IdP, with the back-channel logout URI set to the staging app.
2. Sign in to the staging app through SSO, then sign out at the IdP so that it sends a back-channel logout.
3. Check the result. The staging app's next request must show the user signed out, and its log must not contain the warning below. The IdP's delivery log, where it has one, must show HTTP 200 and not 400.

If the check fails and you need to see the header, register a separate test client whose back-channel logout URI points to a request inspector you control. Never use the production or staging client for this. Decode only the first segment of the captured `logout_token` (base64url JSON). If it contains `typ`, check for `logout+jwt` or `application/logout+jwt`, compared case-insensitively. Delete the captured token after the check.

After deploying, a refused logout logs a warning `OIDC back-channel logout refused: logout_token header [typ] is not logout+jwt.` and the IdP sees HTTP 400 (Auth0 shows it in the tenant logs). If you see it, upgrade or configure the IdP to send `logout+jwt`; until then, back-channel logout from that IdP does not end local sessions.

### Upgrading from a beta

Published betas are disposable. The changes are folded into the two create migrations, so `migrate` on its own leaves an existing beta schema in place. `php artisan oidc:check` reports live schema drift and exits non-zero. Recreate both tables on the verified beta connection. The same applies to the older `v0.x` tags, which predate the 1.0 line. See [the migration freeze decision](./docs/decisions/2026-11-30-migration-freeze-starts-at-1-0-rc.md).

| Table | Change |
| --- | --- |
| `user_identities` | `format_version` is renamed `schema_version` (the fleet's name for a row-format version). |
| `user_identities` | `provider_key` is `NOT NULL` with default `'default'`; the unique keys are (`issuer`, `subject`) and (`user_id`, `issuer`, `provider_key`). |
| `user_identities` | `last_id_token_alg` is nullable `TEXT` with room for longer signing algorithm identifiers. |
| `user_identities` | `name_at_link` and `preferred_username_at_link` are nullable `TEXT`. New snapshots retain up to 1024 characters. `last_acr` remains `VARCHAR(255)`. |
| both | `issuer`, `subject`, `sid`, `sub` and `jti` use the NO PAD binary collation on MySQL (`utf8mb4_0900_bin`) and MariaDB (`utf8mb4_nopad_bin`) instead of `utf8mb4_bin`, so a trailing space no longer folds two identifiers into one. |
| `oidc_logout_revocations` | `replay_key` is `VARCHAR(255)` instead of `CHAR(64)`; new rows store `v2:jti:sha256:<hex>` or `v2:sid:sha256:<hex>`. Restored rows keep their legacy keys, which are still enforced ([docs/stored-formats.md](./docs/stored-formats.md)). |
| both | Every date column (`last_login_at`, `last_auth_time_at`, `received_at`, `created_at`, `updated_at`) is `DATETIME` instead of MySQL `TIMESTAMP`, which ends on 2038-01-19. |

1. **Stop every writer first:** `php artisan down`, stop the queue workers (`php artisan queue:restart`, then make sure none is running) and the scheduler. Keep writers stopped until the replacement tables pass the deploy check. Maintenance mode answers the IdP's back-channel logout calls with 503, and an IdP may not retry them, so keep the window short.
2. **Back up each existing package table as data with explicit column names.** Use `mysqldump --no-create-info --complete-insert <db> user_identities oidc_logout_revocations` or `pg_dump --data-only --column-inserts -t user_identities -t oidc_logout_revocations <db>`. Omit `oidc_logout_revocations` from the dump command if it does not exist. Keep it when present because it holds the session revocations and replay history.
3. **Adapt the dump to the new columns.** Rename `format_version` to `schema_version` in `user_identities`, write `'default'` where `provider_key` is `NULL`, and write the current UTC time where `created_at` or `updated_at` is `NULL` in either table (both are now `NOT NULL`). If the beta used a non-UTC app time zone, review the timestamps before restoring. Beta `last_auth_time_at` and revocation `expires_at` were already written in UTC, while `last_login_at`, `received_at`, and automatic `created_at` and `updated_at` used local wall time. Convert the local values using the time zone in effect when they were written. If you cannot establish which instants the revocation rows represent, reset the ledger and follow step 7 before reopening traffic.
   For **beta.5 and earlier**, the identity dump has no `public_id`, `provider_key` or `format_version`, and the revocation table is absent. Add a distinct UUID v7 to `public_id` on each identity row using Laravel's `Illuminate\Support\Str::uuid7()`. Keep the existing identity `id`, `user_id`, `issuer` and `subject`. Omit `provider_key` and `schema_version` from those inserts to take the new defaults. Leave other missing optional columns out of the inserts.

   For **beta.6 and earlier**, compare the retained identity rows for each `(user_id, issuer)` pair before dropping tables. If several subjects exist for a pair, verify the current subject at the IdP and restore that link only. Keep the other rows in the original backup. The new schema allows one link per user, issuer and default provider key.
4. If you published the migrations, delete the published copies of the existing `create_` files and run `php artisan vendor:publish --tag=oidc-migrations` again.
5. Drop only the existing OIDC tables and delete their `2026_11_05_000000_create_user_identities_table` and `2026_11_22_000000_create_oidc_logout_revocations_table` rows from `migrations` if present. Run `php artisan migrate --path=vendor/qiick/laravel-oidc/database/migrations` if the package loads its migrations. If you publish them, pass each `database/migrations/<file>.php` as a separate `--path` option. On a wholly disposable local database, `php artisan migrate:fresh --seed` recreates every table.
6. **Restore the adapted dumps.** If the old release had no revocation table, leave the new table empty and follow step 7. On PostgreSQL the restored ids leave the new `bigserial` sequences at 1, so reset them before any application insert:

   ```sql
   SELECT setval(pg_get_serial_sequence('user_identities', 'id'), COALESCE((SELECT MAX(id) FROM user_identities), 0) + 1, false);
   SELECT setval(pg_get_serial_sequence('oidc_logout_revocations', 'id'), COALESCE((SELECT MAX(id) FROM oidc_logout_revocations), 0) + 1, false);
   ```

   MySQL and MariaDB move `AUTO_INCREMENT` past the restored ids themselves.
7. **If you cannot restore `oidc_logout_revocations`,** a session the IdP logged out could resume, and a signed logout token could be replayed until it expires. End every SSO session before reopening traffic: clear the session store (or truncate `sessions`), clear the users' `remember_token` column (`UPDATE users SET remember_token = NULL`), and with the `cookie` session driver rotate `APP_KEY` without keeping the old key in `APP_PREVIOUS_KEYS`. Keep maintenance mode on until every logout token the IdP issued before the upgrade has expired (its `exp`, plus `oidc.id_token.leeway_seconds`): until then such a token could be replayed.
8. Code that reads `UserIdentity::$format_version` reads `schema_version`; code that queried `provider_key IS NULL` queries `'default'`.
9. Run `php artisan oidc:check` before reopening traffic.

Recreating the tables without restoring data removes linked OIDC identities,
link snapshots, logout revocations and replay history. Local user accounts
remain in their own table. Users need to sign in and link again where required.

The cache keys gain a format version (`oidc:v1:…`). Discovery documents and JWKS are fetched again, logout revocations are read from the restored table (a cache miss never means "not revoked"), and a login started in the ten minutes before the deploy fails at the callback and has to be started again.

### Versioned digests and session ciphertext

Every stored digest and ciphertext now names its algorithm and version ([docs/stored-formats.md](./docs/stored-formats.md)). Nothing to do beyond recreating the tables above, but **deploy every instance at once and never roll back across this release**: a previous beta cannot read the new rows (its `replay_key` column is too short, and it would miss a replayed logout token whose `jti` was erased) and ends every session already written as `format_version` 3. Later format changes roll out reader first (see the docs page).

- Logout replay keys written before the upgrade (bare SHA-256 of a `jti`, `front:` plus SHA-224 of a `sid`) are still checked, also on rows whose `jti` was erased.
- Session identities are rewritten as `format_version` 3 on their first read, with the cipher that encrypted the `id_token`. From then on, **changing `app.cipher` ends every SSO session** (the users sign in again); rotating `APP_KEY` with `APP_PREVIOUS_KEYS` does not.
- The back-channel rejection rate limiter key gains a version (`oidc:v1:backchannel-logout:…`): its one-minute counter starts again at the deploy.
- `OidcLogoutReceivedEvent::$sessionIdHash` now carries a `v1:sha256:` prefix. For correlation across the upgrade, treat a bare 64-character hexadecimal hash in existing activity logs as legacy SHA-256. Store the tagged value on new entries.

### Login events, roles, and session routes

- Update listeners for `OidcIdentityLinkedEvent`, `OidcLoginSucceededEvent` and `OidcUserProvisionedEvent` and drain or retire any queued jobs carrying the earlier event payloads before deploying. The new payload contains `identityPublicId`. Resolve the identity by `UserIdentity::where('public_id', $event->identityPublicId)->first()` when needed. Use `UserClaimSynchronizationContract` for request-time access to the validated claims.
- Replace any slug in `oidc.roles.organisation` with the immutable `id` from the IdP's organisation membership claim. If a slug was used, review existing assignments of mapped roles before deploying.
- Register `EnsureOidcSessionIsActiveMiddleware` on each route group that uses session authentication outside `web`, after session startup and before authentication. See the [Sanctum example](./README.md#back-channel-logout).

### Personal data export

`Qiick\Oidc\Export\OidcExporter` answers GDPR access and portability requests (fleet rule F37). Call it from the product's export orchestrator with the eraser's subject keys; see the README.

### Logout pruning, cookies and SSO-only mode

When `oidc.enabled` is true, OIDC now schedules hourly logout revocation pruning. Remove any existing app schedule for `oidc:prune-logout-revocations`, or set `oidc.backchannel_logout.schedule` to `false` to keep managing it in the app. Apps that enable OIDC only through a custom provider repository while keeping `oidc.enabled` false should keep their app schedule. Use a shared scheduler cache on multi-server deployments. The command's new `--dry-run` option reports the number of eligible rows before you prune.

Over https the logout state cookie is renamed to `__Host-oidc_logout_state`. Nothing to change; a logout started in the ten minutes before the deploy returns without a matching state, which logs a warning and still redirects.

SSO-only mode (`oidc.sso_only`, formerly `oidc.only`) is now enforced on every session login, including `Fortify::authenticateUsing()` and `Passkeys::authorizeLoginUsing()` callbacks. Keep the `canUseLocalLogin()` check in those callbacks: it refuses earlier, before the second factor. While the mode is on:
- a remember-me cookie of a user who is not a break-glass account no longer restores a session; that user signs in through SSO again;
- an app with its own `SecondFactorChallengeContract` must call `SsoLoginAuthorizationService::recordSecondFactor()` right before the `Auth::login()` that ends its challenge (Fortify's challenge needs nothing);
- the SSO challenge must complete on the app's default guard;
- console commands and jobs that call `Auth::login()` for other users are refused.

`oidc.break_glass.roles` are now also never granted or revoked by IdP role mapping. Remove them from `oidc.roles.map` if they were mapped. Assignments the IdP granted earlier stay in place: if a break-glass role was mapped before, audit who holds it and remove the unintended local exceptions.

### Renamed config keys and environment variables (beta → 1.0)

Config keys now say what they do, and durations carry their unit. The beta
names are **removed** in 1.0, not kept as aliases. A published
`config/oidc.php` that still sets a removed key stops the boot with
`oidc.<old> was renamed to oidc.<new>`, so an old `only => true` can never
silently leave SSO-only mode off. Rename the keys in the published file, and
in any code that sets them at runtime (`config([...])`, a settings UI,
`FakeIdentityProvider::fake(configOverrides: ...)`, which refuses the old names
too).

| Removed key (under `oidc.`) | Current key |
| --- | --- |
| `jit` | `provision_users` |
| `only` | `sso_only` |
| `roles.organization` | `roles.organisation` |
| `id_token.leeway` | `id_token.leeway_seconds` |
| `cache.discovery_ttl` | `cache.discovery_ttl_seconds` |
| `cache.jwks_ttl` | `cache.jwks_ttl_seconds` |
| `cache.jwks_refetch_cooldown` | `cache.jwks_refetch_cooldown_seconds` |
| `http.timeout` | `http.timeout_seconds` |
| `http.connect_timeout` | `http.connect_timeout_seconds` |
| `backchannel_logout.revocation_ttl` | `backchannel_logout.revocation_ttl_seconds` |
| `backchannel_logout.rate_limit` | `backchannel_logout.rejected_requests_per_minute` |

| Removed environment variable | Now |
| --- | --- |
| `OIDC_JIT` | the provisioning setting (`SsoSettingsContract`) |
| `OIDC_ONLY` | the SSO-only setting (`SsoSettingsContract`) |

**Remove the environment variables before deploying.** They are no longer
read, so the package config refuses to load while either is present,
whatever its value (`null` and empty included): every uncached boot,
`oidc:check` and `config:cache` fail with
`The environment variable OIDC_ONLY is no longer read …`. Ignoring
them would fail open (`OIDC_ONLY=true` would leave SSO-only mode off). Search
every environment (`.env`, the orchestrator's secrets, CI) for `OIDC_JIT` and
`OIDC_ONLY`, carry their values into the app's settings ([SSO switches are
application settings](#sso-switches-are-application-settings)), then run
`php artisan oidc:check` in each.

**Rebuild the config cache when you deploy this version.** A cached config
skips the environment entirely, so a cache built before the upgrade would keep
serving the old values without any check. Run `php artisan config:cache` (or
`php artisan config:clear`) as part of the deploy, after updating the package:
it fails while a removed name is still set, and a cache it builds can never
hold one.

`RoleMappingService` takes `organisation:` instead of `organization:` as a
named argument. The commands moved to `Qiick\Oidc\Console\Commands`; their
Artisan names did not change.

The package migrations still load by default. An app that publishes them
(`--tag=oidc-migrations`) now sets `oidc.migrations.load` to `false`.

## From any beta to 1.0.0-beta.9, in one pass

The commands below target the beta line. To move to a release candidate,
follow [Upgrading from a beta](#upgrading-from-a-beta).

1. Update OIDC and Outbound together. If the app still uses the Outbound beta, require it explicitly in the root project.

   ```bash
   composer require 'qiick/laravel-oidc:1.0.0-beta.9' 'qiick/laravel-outbound:^0.2.0-beta.5@beta' --with-all-dependencies
   ```

   A compatible Outbound `^1.0` release also satisfies OIDC. Follow Outbound's upgrade notes for any webhook tables you use.
2. If upgrading from beta.7 or earlier, bring the two package tables up to the beta.8 schema. If you published the migrations, back up the old package copies, remove them and run `vendor:publish --tag=oidc-migrations`. Locally, use `php artisan migrate:fresh --seed` only on a disposable database. On a shared installation, back up `user_identities`, recreate `user_identities` and `oidc_logout_revocations` from the package migrations, then restore identities and expire OIDC sessions. A user can keep one identity per issuer. Review the linked identities for duplicates before restoring them. Databases migrated with beta.8 already have the required schema.
3. Keep your published `config/oidc.php`. Missing keys get the shipped defaults. Boot reports the key and expected type for an invalid value.
4. Apply the MFA settings below before enabling SSO on the upgraded app.
5. Register `{APP_URL}/auth/oidc/logged-out` at the IdP as a post-logout redirect URI and set `oidc.logout.redirect_to`.
6. Point `oidc.cache.store` at a store every app server shares, such as a database or Redis, to consume each login state once.
7. Keep `oidc:prune-logout-revocations` scheduled hourly with Laravel's `onOneServer()` on a shared scheduler cache.
8. Run `php artisan oidc:check` and exercise a real login and logout before switching users over.

Read the notes for each beta you skipped for changes that affect your app.

## 1.0.0-beta.9 (from 1.0.0-beta.8)

**Before deploying with `oidc.mfa.required = true`, verify the second-factor setup.** Users who rely on IdP MFA and have no local second factor need explicit provider trust. With `oidc.only = true`, verify a working local break-glass login before the upgrade.

For Signaculum installations that rely on MFA at the IdP, set these values in the `mfa` section of the published `config/oidc.php`.

```php
'mfa' => [
    'required' => true,
    'trust_provider' => true,
    'amr_values' => ['mfa'],
    'acr_values' => ['urn:qiick:loa:mfa'],
    // Keep your other published MFA settings.
],
```

For another IdP, verify its signed claims before setting the accepted values. For local-only MFA, clear both provider allowlists and enroll users or bind a working second-factor adapter. `oidc:check` shares setup diagnostics with `oidc:configure` and exits non-zero for ignored lists or required MFA without a usable configured path. Check custom adapters with a real login. A required challenge that returns `null` refuses the login and rolls back JIT provisioning and role changes on the provisioning connection.

Back-channel logout counts rejected requests against `oidc.backchannel_logout.rate_limit` (600 per sender IP per minute by default, `null` to disable). Configure Laravel's `TrustProxies` if OIDC sits behind a reverse proxy. Beta.9 uses the replay index and schema shipped with beta.8.

## 1.0.0-beta.8 (from 1.0.0-beta.7)

- Recreate the beta package tables using the procedure above. The identity owner key becomes nullable for anonymised rows, and logout revocations add a replay fingerprint. Preserve linked identities from a backup and expire OIDC sessions when replacing the logout revocation table.
- The app continues to control OIDC session duration. The new `oidc.backchannel_logout.max_retention_seconds` defaults to 30 days. Before deploying, choose a ceiling that covers `session.lifetime` (minutes) and the IdP's logout token lifetime plus its replay allowance. Schedule `oidc:prune-logout-revocations` hourly.
- Call `OidcEraser` from the product erasure orchestrator before deleting the user. The identity foreign key still cascades as a safety net.
- Keep `OIDC_ALLOW_PRIVATE_HOSTS=true` for an IdP on a private network. It now takes effect with outbound v0.2.0-beta.2.

## 1.0.0-beta.7 (from 1.0.0-beta.6)

- **Database:** recreate the package tables (step 3 above). `user_identities` has a unique `(user_id, issuer)` key instead of a plain index.
- **Post-logout return route:** see below. Until the new URI is registered, logout does not end the IdP session.
- **Encrypted `id_token` in the session:** the session payload moves to `format_version` 2 and the stored `id_token` is encrypted with `APP_KEY`. Version 1 sessions written by beta.6 are still read and re-encrypted, so the upgrade signs nobody out. Rotating `APP_KEY` without listing the old key in `APP_PREVIOUS_KEYS` now signs SSO users out.
- **Single-use login `state`:** the callback consumes each `state` on `oidc.cache.store` (the app's default store when null). With several app servers that store must be shared; the array driver refuses every SSO callback unless `APP_ENV` is `testing`. `oidc:configure` checks it.
- **Requested `acr`:** a login that asked for an `acr` (`oidc.mfa.request_acr_values`, `acr_values` or the `claims` parameter) and got none of the requested values no longer counts as MFA, even with `amr=mfa`: the app's second factor runs. Set `oidc.mfa.require_requested_acr = true` to refuse such a login instead.
- **Recent login:** new `oidc.mfa.max_age` (or `ProviderConfigurationData::$maxAge` from an app repository). `AuthorizationCodeFlowService::redirect()` throws `InvalidArgumentException` for a `max_age` that is not a whole number of seconds, 0 or more.
- **Missing email:** a login whose `id_token` and userinfo carry no email is refused with the new reason `email_not_released`. An app that maps `LoginRefusalReasonEnum` cases to its own messages adds that case.
- **`oidc:import-legacy-subjects`:** the issuer comes from the bound `ProviderConfigurationRepositoryContract`, never `oidc.issuer`. While SSO is not configured, pass `--issuer`. `--dry-run` now works before the package migration.
- **Logout route throttle:** `GET /auth/oidc/logged-out` allows 60 requests a minute.
- **Logout event:** `OidcLogoutReceivedEvent` is dispatched for every stored logout; listen to it for the app's activity log.
- Apps that construct `AuthorizationCodeFlowService` pass `leewaySeconds`, `isRequestedAcrRequired`, `cache` and `isArrayCacheAllowed`. `FortifySecondFactorChallengeService` accepts optional Fortify class names for test adapters.
- Internal services are resolved through the container. `SessionRevocationService` now receives the event dispatcher and `leewaySeconds`. `IdentityProviderHttpService::UnlimitedTimeoutSeconds`, `IdentitySessionService::PENDING_SECONDS` and `RoleMappingService::ALWAYS_FORBIDDEN_ROLES` were removed. `JwtValidatorService::supportedAlgorithms()` replaces `JwtValidatorService::SUPPORTED_ALGORITHMS`.

### Post-logout return route

RP-initiated logout now sends a `state` and, by default, asks the IdP to return to the package route `{APP_URL}/auth/oidc/logged-out`, which checks that state and then redirects to `oidc.logout.redirect_to` (default `/`).

- **Register `{APP_URL}/auth/oidc/logged-out` at the IdP** as a post-logout redirect URI (`php artisan oidc:configure` prints it). **Until it is registered, logout does not end the IdP session:** Keycloak (and, as far as we know, other IdPs) refuses the whole end-session request with "Invalid redirect uri", so the next "Sign in with SSO" signs the user back in silently. Register it before deploying this release.
- Set `oidc.logout.redirect_to` to the page users should land on (for example `/login`).
- An app that sets `oidc.post_logout_redirect_uri`, or passes `postLogoutRedirectUri` from its own `ProviderConfigurationRepositoryContract`, keeps its URI. A URI other than the package route skips the state check; pass `route('oidc.logged-out')` there to keep the check.
- An app that owns its routes can leave the route out with `oidc.routes.except = ['oidc.logged-out']`; the default post-logout URI then falls back to `{APP_URL}/`.

## 1.0.0-beta.6 (from 1.0.0-beta.5)

- **Database:** recreate the package tables. The `user_identities` create migration gained the link snapshots, the last-login columns, `format_version` and `metadata`, and `oidc_logout_revocations` is a new table.
- Schedule `php artisan oidc:prune-logout-revocations` hourly.
- **Outbound:** see below.

### Adopting `qiick/laravel-outbound`

#### Composer

```bash
composer require 'qiick/laravel-oidc:1.0.0-beta.9' 'qiick/laravel-outbound:^0.2.0-beta.5@beta'
```

No separate outbound publish is required for OIDC. Keep using the OIDC config keys below.

#### Config (public keys unchanged unless noted)

| Key / env | Effect |
| --- | --- |
| `oidc.http.allow_private_hosts` / `OIDC_ALLOW_PRIVATE_HOSTS` | When `true`, private / loopback / link-local hosts and plain `http` are allowed together (lab / Docker IdPs). Cloud metadata stays blocked. Mapped onto outbound `UrlGuardOptions`. |
| `oidc.http.timeout` / `OIDC_HTTP_TIMEOUT` | Per-hop timeout for IdP calls (seconds, default `10`). **`0` still means no practical limit** (mapped to a 24h ceiling for outbound's ≥1s contract). |
| `oidc.http.connect_timeout` / `OIDC_HTTP_CONNECT_TIMEOUT` | **New (optional).** TCP connect timeout (seconds, default `10`, same as before). `0` means no practical limit. |
| `oidc.http.max_response_bytes` / `OIDC_MAX_RESPONSE_BYTES` | **New.** Cap on IdP response bodies (default `1048576`). |

Do not rely on `OUTBOUND_ALLOW_PRIVATE_HOSTS` for this package: OIDC builds its own guard / pinned client privately and maps `oidc.http.allow_private_hosts` onto the options it passes. Installing both packages does not let outbound's SSRF or timeout ceilings override IdP calls.

#### Removed

- `Qiick\Oidc\Services\RemoteUrlGuardService` — construct outbound's `Qiick\Outbound\Ssrf\RemoteUrlGuard` in tests if needed. `FakeIdentityProvider::fake()` only rebinds OIDC's private host resolver (`OidcOutboundStackFactory::HostResolverBinding` / `oidc.ssrf.host_resolver`), never the shared outbound singletons.

#### Behaviour

IdP HTTP still refuses redirects, still pins with `CURLOPT_CONNECT_TO`, and still fails closed on SSRF. Outbound additionally enforces response size limits on every IdP call.

**NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`) and Teredo (`2001::/32`) are now always blocked**, including when `OIDC_ALLOW_PRIVATE_HOSTS=true`. Previously those transition prefixes could be reached under the private-host opt-in; outbound's guard refuses them unconditionally so an IdP URL or DNS answer cannot tunnel to metadata or loopback through them.

## 1.0.0-beta.5 (from 1.0.0-beta.4)

The `2026_11_18` collation migration is folded into the `user_identities` create migration; the schema is unchanged. Delete the `migrations` row of the removed file (or recreate the database) to keep `migrate:status` clean. An app that published the migrations deletes the published `2026_11_18` file.

## 1.0.0-beta.4 and 1.0.0-beta.3

No action. IdP URLs that spell an IP address in decimal, octal, hex or short form are refused, and every server-side IdP call is pinned to the address the SSRF guard checked. With `OIDC_ALLOW_PRIVATE_HOSTS=true` a host name that nothing can resolve is refused, and the Alibaba Cloud and Oracle Cloud metadata addresses stay blocked.

## 1.0.0-beta.2 (from 1.0.0-beta.1)

- Run `php artisan migrate` (beta.5 folds this migration into the create migration).
- On MySQL and MariaDB, compare `user_identities` with the IdP's users if the IdP issues subjects that differ only in case: beta.1 matched them case-insensitively.
- A `sub` with leading or trailing whitespace is refused; a user linked under one must be linked again.
- Remove any app workaround that moved `EnsureOidcSessionIsActiveMiddleware` before `auth`: the package does it now.

## 1.0.0-beta.1

First install: `composer require qiick/laravel-oidc:^1.0@beta`, `php artisan vendor:publish --tag=oidc-config`, `php artisan migrate`, `php artisan oidc:configure`. Moving from the Socialite client copied in Externa and Excubia App: [`docs/MIGRATION.md`](./docs/MIGRATION.md). The defaults to announce (auto-link off, verified email required, no remember-me for SSO, SSO does not skip the app's 2FA) are in the README, "Security-relevant defaults".

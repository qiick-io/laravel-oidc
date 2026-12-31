# Changelog

All notable changes to **laravel-oidc** (`qiick/laravel-oidc`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0-rc.14] - 2026-12-31

### Changed

- **Docs.** The README threat model says that Laravel's HTTP client events carry the client secret and the tokens, and what an app must do about it. The public API page names `SsoOnlyModeService::isActive()`, `AuthenticatedIdentityData::claim()`, `ProviderConfigurationData::isPublicClient()` and `PersonNameData::fullName()`, and lists the other public members that stay internal (#296).

### Removed

- **`ProviderConfigurationData::$clientSecret`.** The property deprecated in `1.0.0-rc.13` is removed, as announced. Call `clientSecret()` instead (#296). See [UPGRADING](./UPGRADING.md).

### Security

- **Database errors in the SSO callback and front-channel logout.** A database error while linking or provisioning a user no longer reaches the app's exception handler, whose message repeated the query bindings (name, email, password hash, issuer and `sub`). The package logs the exception class and code only and sends the user back to the login page with the generic SSO message. A database error while storing a front-channel logout is logged the same way and answers `400` (#296).
- **Database errors in erasure, export and role mapping.** `OidcEraser` and `OidcExporter` now also hide a `DeadlockException` or any other `PDOException`, not only a `QueryException`, so a deadlock inside the caller's transaction no longer carries the issuer and `sub` bindings. When the Spatie role synchronization hits a database error, it logs the role, the exception class and the code instead of the message (#296).

## [1.0.0-rc.13] - 2026-12-31

### Changed

- **Project governance.** The governance and contribution guides document maintainer responsibilities and private reporting. The code of conduct includes the full Contributor Covenant 2.1 (#290).

### Deprecated

- **`ProviderConfigurationData::$clientSecret`.** Reading the property raises an `E_USER_DEPRECATED` notice for the rest of the 1.0.0 release candidates and stops working in `1.0.0`. Call `clientSecret()` instead (#292).

### Security

- **Client secret kept out of debug output.** `ProviderConfigurationData` no longer holds the client secret in a property. `dump()`, `dd()`, `var_dump()`, `print_r()`, `var_export()`, array casts, JSON and log context of the object do not show it, and neither do stack trace frames that receive the object. Read the secret with `clientSecret()`. `serialize()` and `unserialize()` of the object throw `LogicException`, also for a payload an earlier release wrote, so drop cached copies before you deploy (#292).
- **Session id_token kept out of debug output.** The id_token remembered for the SSO session is protected the same way. It no longer appears in a stack trace when the session cannot be encrypted (#292).

### Upgrade notes

- Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. Replace `$clientSecret` with `clientSecret()`; drop cached or queued `ProviderConfigurationData` copies before you deploy because `serialize()` and `unserialize()` now throw. No config change or migration is required. See [UPGRADING](UPGRADING.md#100-rc13-from-100-rc12).

## [1.0.0-rc.12] - 2026-12-29

### Added

- **Custom IdP DNS in tests.** Pass `hostResolver` to `FakeIdentityProvider::fake()` to supply deterministic DNS answers through the IdP transport's usual destination checks (#285).

- **Pending SSO identity promotion.** `SsoLoginAuthorizationService::hasPromotedPendingSsoIdentity()` tells apps whether the latest login on a guard promoted a readable pending SSO identity for the user during this request (#286).

### Changed

- **Fake identity provider.** Construction and use now require `APP_ENV=testing` (#285).
- **Mutation CI.** Run the testing helpers in a dedicated shard and use focused tests for mutations in `FakeIdentityProvider`. The pull request job also checks changed testing helpers (#285).

### Upgrade notes

- Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. No config change or migration is required. Run fake IdP tests with `APP_ENV=testing`, and pass a `hostResolver` if those tests supply custom DNS answers. See [UPGRADING](UPGRADING.md#100-rc12-from-100-rc11) for both public API changes.

## [1.0.0-rc.11] - 2026-12-28

### Added

- **SSO session inspection.** `StepUpAuthenticationService` adds `hasPendingSsoSession()`, `hasSsoSessionState()` and `ssoSessionIdentity()` for host applications. The methods report pending or stored SSO state, including an expired challenge that left an unreadable identity, and return a completed SSO session's issuer, subject and authentication timestamps through the readonly `SsoSessionIdentityData` (#281).

### Upgrade notes

- Run `composer update qiick/laravel-oidc`, then `php artisan oidc:check`. The new APIs are optional for existing integrations. No config change or migration is required when upgrading from rc.10. See [UPGRADING](UPGRADING.md#100-rc11-from-100-rc10).

## [1.0.0-rc.10] - 2026-12-28

### Security

- **Back-channel logout after key rotation.** Let back-channel logout refresh signing keys through the shared cooldown even above the sender's rejection limit. Document trusted proxy setup for per-sender accounting (#276).
- **Email mailbox names.** Validate the email mailbox name before ASCII case normalisation in auto-linking and just-in-time provisioning (#274).
- **Breaking: authenticated identity tokens.** Keep tokens out of authenticated identity casts, JSON and log output. Expose raw tokens through explicit accessors and refuse PHP serialization of these request-scoped identities. The public properties `AuthenticatedIdentityData::$idToken` and `$accessToken` are replaced by `idToken()` and `accessToken()` (#275).
- **Outbound minimum.** Require and test `qiick/laravel-outbound` 1.0.0-rc.7, which fixes [GHSA-m74w-v24f-9vjr](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-m74w-v24f-9vjr) (#279).

### Upgrade notes

- Replace reads of `AuthenticatedIdentityData::$idToken` and `$accessToken` with `idToken()` and `accessToken()`, and stop serializing the object into a cache or queue payload.
- First-time email linking and provisioning need an ASCII mailbox name. Existing issuer and subject links keep working.
- Keep `oidc.cache.jwks_refetch_cooldown_seconds` above 0 and configure `TrustProxies` behind a load balancer.
- Update OIDC and Outbound together and follow the [Outbound rc.7 upgrade notes](https://github.com/qiick-io/laravel-outbound/releases/tag/v1.0.0-rc.7) for its new migration. Then run `php artisan oidc:check`. See [UPGRADING](UPGRADING.md#100-rc10-from-100-rc9).

## [1.0.0-rc.9] - 2026-12-26

### Changed

- **Threat model and setup notes.** The README now says that the redirect URIs follow the request host unless `oidc.redirect_uri` is set or `TrustHosts` limits the hosts, how much the front-channel logout endpoint can store, that `--client-secret` shows in the shell history and the process list, and when default provisioning marks the email as verified.

- **Support policy.** `SECURITY.md` says how long a major version is supported. The current major version gets every fix. The previous one gets security fixes for 6 months after the next one ships, and never past the end of security support of the newest Laravel version it supports. New Laravel versions are added in minor releases.

### Fixed

- **Password confirmation in SSO-only mode.** The README said that a signed-in user can always confirm the current password. It now says that Fortify's password confirmation refuses users without local sign-in, and names the ways that work (#267).

### Security

- **Outbound minimum.** The package requires `qiick/laravel-outbound:^1.0.0-rc.6`. Outbound rc.6 fixes [GHSA-rhg7-5ff2-679h](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-rhg7-5ff2-679h) and includes the earlier fixes for [GHSA-47xv-f877-7fwf](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-47xv-f877-7fwf) and [GHSA-r3pv-xv7j-p946](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-r3pv-xv7j-p946). CI tests rc.6 as the minimum.

### Upgrade notes

- Run `composer update qiick/laravel-oidc qiick/laravel-outbound --with-all-dependencies`. The package's PHP code, config keys and tables are unchanged. See [UPGRADING](UPGRADING.md#100-rc9-from-100-rc8).

## [1.0.0-rc.8] - 2026-12-25

### Added

- `oidc:check` and `oidc:configure` warn when a middleware group uses the Laravel session without `EnsureOidcSessionIsActiveMiddleware`, for example `api` with Sanctum's `statefulApi()`. A user the IdP signed out stays signed in there.
- They also fail when `oidc.post_logout_redirect_uri` is not an absolute http or https URL.

- **Step-up through SSO.** `StepUpAuthenticationService` starts a new authentication at the IdP and exchanges its code for a component that owns `state`, nonce and the PKCE verifier, such as `qiick/laravel-access`. It refuses an answer from another IdP account than the signed-in user's. `isSsoSession()` tells whether a session came from an SSO login. Apps no longer need the internal discovery, HTTP and token services for this.
- `AuthorizationCodeFlowService::assertProviderIsUsable()` checks an issuer against a fresh discovery document, for a settings page.

### Changed

- **Role mapping logs one warning when the login has no readable role claim.** The roles already assigned stay, as before.

### Removed

- **Breaking: `oidc.remember` is gone.** An SSO login never sets the remember-me cookie: the IdP cannot end a session that the cookie restored, and a logout token without `sub` leaves the cookie valid. A config that still has the key, with any value, stops the boot with a hint. `oidc:check` also reports a key set at runtime.
- **Breaking: `SecondFactorChallengeContract::challenge()` loses its `$shouldRemember` parameter.** With `oidc.remember` gone it could only be `false`. An app class that still requires it stops with a PHP fatal error.

### Fixed

- `RpInitiatedLogoutService::endSessionUrl()` leaves out a post-logout URI that is not an absolute http or https URL, also one from an app's own provider repository, and logs a warning. It was sent to the identity provider as it was.
- A very large `oidc.http.timeout_seconds` or `oidc.http.connect_timeout_seconds` counts as 24 hours. It threw a `TypeError` on the first request to the IdP.

- **Rollbacks and rolling deploys.** A discovery document cached by a newer release with one more field made every login and logout answer 500 until the cache entry expired. Unknown fields are now ignored, and a cached document with a missing or changed field is read from the identity provider again.

- **SSO sessions end when SSO is turned off.** They stayed open until they expired, while the logout endpoint answered 404, so the IdP could no longer end them. `EnsureOidcSessionIsActiveMiddleware` now ends such a session on its next request. Local sessions stay, and settings that cannot be read sign nobody out.
- **Expired logout records are pruned while SSO is off.** The hourly `oidc:prune-logout-revocations` was skipped, so rows with `sub`, `sid` and `jti` stayed past their expiry.

- **Email addresses with an internationalised domain.** Auto-link and provisioning refused a verified address such as `anna@müller.example` with "missing email claim". The domain is now converted to its ASCII form (`xn--mller-kva.example`), and the new user is stored with it. An existing local account and `oidc.allowed_domains` match in either spelling.

### Upgrade notes

- Delete `remember` from `config/oidc.php` and clear the configuration cache before you update. If the option was on, end the cookies already set as [UPGRADING.md](UPGRADING.md) describes.
- If your app implements `SecondFactorChallengeContract`, remove `$shouldRemember` from `challenge()`, or give it the default `false` before you update.

- If `oidc.post_logout_redirect_uri` holds a relative path, replace it with the absolute URL registered at the identity provider. `oidc:check` now fails for it, and the logout request leaves it out.

- Turning SSO off now signs out every user who signed in through SSO, including the administrator who turns it off. Say so next to the switch in your settings page.

- Run `php artisan oidc:check` after the update. See [UPGRADING](UPGRADING.md#100-rc8-from-100-rc7).

## [1.0.0-rc.7] - 2026-12-25

### Fixed

- A rejected back-channel logout answers 400 instead of 500 when the rejection counter cannot be written, for example with the database cache on a busy SQLite file.

### Security

- **An outage of the identity provider can no longer exhaust the PHP workers (GHSA-pfhw-348h-hx4w).** While the IdP did not answer, every request to the public back-channel logout endpoint waited for the full HTTP timeout (10 seconds by default), also when it carried no valid token and when its sender was already over the rejection limit. A few parallel requests could make the app unreachable. Now:
  - A `logout_token` whose header is unreadable or names another type is refused before any request to the IdP.
  - The rejection limit is read first. A sender over it triggers no request to the IdP. A valid logout from the same address still passes while discovery and the signing keys are cached.
  - After a failed read of discovery or of the keys the package waits 5 seconds, then 10, then 20, up to `oidc.cache.jwks_refetch_cooldown_seconds`, and lets one request try when a pause ends. This also covers the login redirect.
  - Discovery and the keys are read with a timeout of 5 seconds, or the configured one if it is lower.
  - The endpoint no longer names the host it could not reach, which could be an internal one (`oidc.http.server_origin`). The log still does.
- **SSO-only mode no longer reveals that a password is right (GHSA-hwx7-v8mf-mw76).** A correct password of a user who must use SSO got its own error message and a faster answer, so someone could test leaked passwords without signing in. With Fortify's default password check, a user with two-factor authentication even reached the challenge. A correct password now fails exactly like a wrong one: same message, `Failed` event, rate limit and time. `Auth::validate()` also returns `false` in both cases.

### Upgrade notes

- If your app checks passwords in its own code, such as `Fortify::authenticateUsing()`, return `null` when `SsoOnlyModeService::canUseLocalLogin($user)` is false.
- Tests and translations must no longer expect "Password sign-in is disabled. Use single sign-on.". Every refused local login now shows `auth.failed`.
- Keep `oidc.cache.jwks_refetch_cooldown_seconds` above 0, and configure `TrustProxies` behind a reverse proxy.
- Run `php artisan oidc:check` after the update. See [UPGRADING](UPGRADING.md#100-rc7-from-100-rc6).

## [1.0.0-rc.6] - 2026-12-24

### Added

- `oidc:check` and `oidc:configure` report a `login page` check, which warns when no route matches `oidc.login_url`. A new Laravel app has no `/login` route.

### Changed

- README, migration docs and install commands no longer pin the current release candidate. Install with `qiick/laravel-oidc:^1.0@rc` and `qiick/laravel-outbound:^1.0@rc` until `1.0.0`. The Packagist badge includes prereleases. The historical `^1.0@beta` first-install line stays under the beta upgrade notes.

- **Contributing:** a pull request now records its changes in its own file in `changelog.d/` instead of `CHANGELOG.md`. The release pull request folds the files into the new version section. CI fails when a pull request adds lines under `[Unreleased]`.

### Removed

- The query scope `OidcLogoutRevocation::attributableTo()` (`scopeAttributableTo`). It was not documented, and only the eraser used it.

### Fixed

- `RpInitiatedLogoutService::endSessionUrl()` returns `null` when a custom provider repository cannot build its settings, so the app can still complete local logout.

- **Parallel back-channel logouts on SQLite are no longer lost.** With Laravel's default SQLite settings some of them answered 500 with `database is locked`, and those sessions stayed signed in. The package now waits and tries again, also when it replaces the user's remember token. If the database is still unavailable, the endpoint answers 400 instead of 500, as Back-Channel Logout 1.0 §2.8 asks for a failed logout, and stores nothing. The README lists the SQLite settings to use.

- The migration guide passes the issuer exactly as the IdP publishes it, and the public API page says that migrations are forward-only from the first 1.0 release candidate.

- **Erasing a user no longer slows down with every stored logout.** The eraser made one cache lookup for each session-only logout of the issuer, inside its transaction. With 200,000 such rows one erasure took 31 seconds on PostgreSQL. It now reads them in batches before the transaction, and inside it reads and locks only the person's rows. The report counts the same rows and cache entries.

- **A wrong host setting no longer breaks every page.** With a `session.lifetime` that was not an integer, or an `oidc.cache.store` that `config/cache.php` does not define, every `web` request answered 500, also with SSO off. The package now accepts a digit string such as an uncast `env('SESSION_LIFETIME')`. Other wrong values stop the boot when `oidc.enabled` is on, and `oidc:check` reports them also while SSO is off. `oidc:configure` lists them as a failed `host settings` check.
- **The `cookie` session driver is reported.** It cannot hold an SSO session, so a login succeeded and was gone on the next request. `oidc:check` and `oidc:configure` now fail for it, and the README names the requirement.

- **`openid` is always requested.** When an app's own provider repository returned scopes without `openid`, the authorization request left it out. `ProviderConfigurationData` now adds it, as the README says.
- **IdP roles and groups with a numeric name can be mapped.** PHP stores the key `'1001'` in `oidc.roles.map` as an integer. The boot refused such a map, and a map set at runtime lost the entry. An entry without its role name (key `0`) is still refused.
- The provisioning contract says that the email can be unverified when `oidc.require_verified_email` is off.

- **Publishing the migrations of an installed app.** `vendor:publish --tag=oidc-migrations` gave the copies a new date, so the next `migrate` tried to create tables that already existed and failed. The copies now keep the package's file names. The internal `.frozen` file is no longer published.
- The README names the `webhook_*` tables and the scheduled command that `qiick/laravel-outbound` adds, and says which UUID to pass to the eraser and exporter when the user model has no `public_id`.

### Security

- **Auto-link needs a verified local email for every user model (GHSA-mx9r-g2h5-v4qc).** The local address was checked only for models that implement `MustVerifyEmail`. With another model, an SSO login could be linked to an account that someone else had registered with that address and whose password they still know. Such an account is now refused with `local_email_not_verified`. Auto-link is off by default.

- An `id_token` whose `sid` is longer than 255 characters is refused at login, the limit both logout channels already apply.

- **`logout_token` is read from the request body only.** A token in the query string was accepted and could end up in access logs.

- **Landing pages stay on the app.** `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` accepted absolute and protocol-relative URLs, so a wrong config value made the login and logout redirects leave the app. Each must now be a path on this app. Another value stops the boot, and one set later at runtime is replaced by the default with a warning.
- **Clock leeway is capped at 300 seconds.** `oidc.id_token.leeway_seconds` had no maximum, so a large value accepted long-expired tokens. A larger value now stops the boot, and one set later at runtime counts as 300.

- **A session ended by the identity provider is closed before any other middleware runs.** The check ran directly before `auth`. Middleware that an app placed between `StartSession` and `auth` still saw the signed-out user on the first request after a logout. The check now stands directly after `StartSession` in the `web` group and in the priority list, also when an app provider adds its own middleware there later.

### Upgrade notes

- If you use auto-link, check that `email_verified_at` is filled only for people who proved that they own the address. A local account without it is no longer linked. Verify the address, or link the person with `oidc:import-legacy-subjects`.
- Review existing links with `link_method = 'auto_link_email'` in `user_identities` whose user has no `email_verified_at`.

- Set `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` to paths with one leading slash, such as `/dashboard`. Replace an absolute URL, a path without the slash or an empty value. At runtime use `route('dashboard', absolute: false)`.
- Set `oidc.id_token.leeway_seconds` to 300 or less.

- Run `php artisan oidc:check` before you deploy. If it names `session.lifetime` or the cache store, correct that setting. If it names the session driver, set `SESSION_DRIVER` to `database`, `redis` or `file`.

- If your app ran the dated copies that an earlier release published, keep them and do not publish again. If those copies are still pending, delete them and publish again.

- Run `php artisan oidc:check` after the update. See [UPGRADING](UPGRADING.md#100-rc6-from-100-rc5).

## [1.0.0-rc.5] - 2026-12-22

### Upgrade notes

- Review account linking and provider settings, then run `php artisan oidc:check`. See [UPGRADING](UPGRADING.md#100-rc5-from-100-rc4).

### Security

Security: fixes GHSA-72jm-hh6w-4m54

### Changed

- `conventions.adopted` drops F38 until `SECURITY.md` records the 2028-03-17 support date at the 1.0.0 tag. The tag-push `signed-tag` job moved from `security-release.yml` into `.github/workflows/signed-tag.yml`, so a `v*` tag push reports one `signed-tag / verified` check. Release-time verification stays in `release-sbom.yml`.

## [1.0.0-rc.4] - 2026-12-21

### Upgrade notes

- Verify the registered callback URI, check custom provider configuration and handle a missing provider logout redirect. See [UPGRADING](UPGRADING.md#100-rc4-from-100-rc3).

### Fixed

- The default callback URI follows the named `oidc.callback` route when an app changes the prefix or registers its own callback. Register that route's URI at the IdP. An explicit `oidc.redirect_uri` takes precedence.
- `oidc:check` reports missing provider credentials when the application enables OIDC, including with a custom provider repository. A stale `oidc.enabled` override produces a warning when the application has disabled OIDC.
- RP-initiated logout returns no provider redirect when discovery fails, so the app can still complete local logout.
- The [beta restore guide](./UPGRADING.md#upgrading-from-a-beta) covers UUID v7 backfills for beta.5 and earlier and duplicate identity links for beta.6 and earlier.

## [1.0.0-rc.3] - 2026-12-17

### Upgrade notes

- **Requires `guzzlehttp/guzzle` `^7.19.1 || ^8.8.1`** (was `^7.17.4 || ^8.6.4`). From `1.0.0-rc.2`, update Guzzle with OIDC. See [UPGRADING](./UPGRADING.md#100-rc3-from-100-rc2).
- **Requires phpseclib `^4.0.4` and firebase/php-jwt `^7.3.0`.** Update both dependencies with OIDC to allow installation alongside Laravel Passport 13.12 or later and MCP OAuth. See [UPGRADING](./UPGRADING.md#phpseclib-4).
- **The SSO switches are application settings.** `OIDC_ENABLED`, `OIDC_PROVISION_USERS`, `OIDC_AUTO_LINK`, `OIDC_SSO_ONLY` and `OIDC_FRONTCHANNEL_LOGOUT` are no longer read. Bind the new `SsoSettingsContract` to audited settings in the app's UI. Unbound, the default `ConfigSsoSettingsRepository` reads the config defaults (all off). `OIDC_SSO_ONLY` and `OIDC_FRONTCHANNEL_LOGOUT` stop the boot while set, because ignoring them would fail open. A binding throws when its store cannot be read; SSO-only mode then stays enforced, back-channel and RP-initiated logouts are still delivered, and the post-logout return (`{prefix}/logged-out`) still redirects the browser. Rebuild the config cache during the cutover. See [UPGRADING](./UPGRADING.md#sso-switches-are-application-settings).
- **Requires `qiick/laravel-outbound:^1.0.0-rc.1`.** An app that rebinds `OidcOutboundStackFactory::HostResolverBinding` binds a `Qiick\Outbound\Contracts\HostResolverContract`.
- **Remove `OIDC_ALLOW_PRIVATE_HOSTS` from the environment and from published config, then rebuild the config cache.** Use `oidc.http.allow_private_hosts` in local development config only. The default allows public HTTPS providers.
- **Recreate both package tables** on existing beta installations. The `create_` migrations now include `TEXT` for `last_id_token_alg`, `name_at_link` and `preferred_username_at_link`. Back up both tables, review any timestamps written by a non-UTC app, and follow the [beta upgrade steps](./UPGRADING.md#upgrading-from-a-beta).
- Set `oidc.roles.organisation` to the immutable provider organisation ID. Update login event listeners to read `identityPublicId`, and logout activity log consumers to accept `v1:sha256:<hex>` for `sessionIdHash`.
- **The beta config keys and environment variables are removed** (`only`, `jit`, `roles.organization`, the unit-less durations, `OIDC_ONLY`, `OIDC_JIT`). A published config that still sets a removed key, or an environment that still sets `OIDC_ONLY` or `OIDC_JIT`, stops the boot (and `oidc:check` and `config:cache`) with the current name; rename them before deploying, and rebuild or clear the config cache as part of the deploy.

### Security

- Require phpseclib 4.0.4 or later on the 4.x line to include the fixes for PKSA-pk8b-hbrx-nn4d, PKSA-6mz8-zz6m-8jbg and PKSA-5x6q-bzm1-kg3t. PS256 still requires a 32-byte salt (RFC 7518 §3.5).
- **Explicit JWT typing (RFC 8725 §3.11).** If a `logout_token` includes `typ`, it must be `logout+jwt` (case-insensitive, with `application/logout+jwt` also accepted). OIDC Back-Channel Logout 1.0 §2.4 recommends explicit typing. Untyped logout tokens can pass the same signature, claim and replay checks. The `id_token` is refused when typed `at+jwt` or `logout+jwt`, when it supplies a non-string `typ` (including JSON `null`), or when it carries the back-channel logout event. IdPs that send `typ: JWT` for logout receive HTTP 400. See [UPGRADING](./UPGRADING.md#logout-token-type).
- The logout event member of a `logout_token` must be a JSON object (BCL §2.4). A signed token whose member value was a JSON array, such as `[]`, was accepted before, because objects and arrays both decode to PHP arrays. Strings, booleans and other primitives were already refused.
- Require Guzzle `^7.19.1 || ^8.8.1` to include the fixes for [PKSA-3vmw-783p-b41f](https://github.com/guzzle/guzzle/security/advisories/GHSA-q8xj-qg45-4pvq) and PKSA-m2sm-vwsc-j9wy.
- OIDC identity and revocation timestamps use UTC across database writes, reads, and comparisons. Logout notices continue to revoke sessions after a cache clear in apps with non-UTC time zones.
- The three login and linking events carry the linked identity's public UUID, keeping credentials and user attributes out of queued listener payloads. Logout activity correlation uses a versioned digest.
- Organisation role mapping checks the immutable membership ID. The session revocation middleware is supported for session-authenticated routes outside `web`, including Sanctum SPA routes.
- **SSO never links to or re-provisions over a soft-deleted account.** With a host user model that uses `SoftDeletes`, auto-link and JIT looked the email up without trashed rows: auto-link fell through to JIT, which then failed on the host's unique email (a server error) or, without one, created a second account for a deleted person's address. A soft-deleted account with the verified email now refuses the login with the new `LoginRefusalReasonEnum::DeletedUser` (`deleted_user`, "An account with this email was deleted. Ask an admin to restore it."), and nothing is written. Apps that map refusal reasons to their own messages add the new case.
- Every stored digest and ciphertext names its algorithm and version, so a later change needs no migration (docs/stored-formats.md). Logout replay keys are `v2:jti:sha256:…` / `v2:sid:sha256:…` in a `VARCHAR(255)` column, and the legacy keys of restored rows are still enforced, also after erasure cleared the raw `jti`. The session `id_token` envelope is `format_version` 3 and names its cipher; versions 1 and 2 are still read and upgraded, and an unknown version or cipher ends the session. The back-channel rate limiter key is versioned. A signed logout token is refused while an erased revocation holds a replay key version this release cannot compute, and an explicit `null` session `format_version` ends the session. Deploy every instance at once; no rollback across this release.
- Over https, the RP-initiated logout state cookie is now `__Host-oidc_logout_state`: Secure, `Path=/` and no `Domain`, also when `session.domain` is set or the app runs under a sub-path. Over plain http it keeps its name and route-directory path but no longer takes the session domain (#122).
- SSO-only mode is now enforced on every session login, so apps that sign in through `Fortify::authenticateUsing()`, `Passkeys::authorizeLoginUsing()`, `Auth::login()` or a remember-me cookie can no longer bypass it; a refused login, or one whose check fails, is rolled back for the refused user only. A parked SSO identity counts only with request-local proof that the app's second factor passed (Fortify's `ValidTwoFactorAuthenticationCodeProvided`, or `SsoLoginAuthorizationService::recordSecondFactor()` for a custom challenge). Remember-me cookies of users who are not break-glass accounts no longer restore a session while the mode is on. `oidc.break_glass.roles` are never granted by IdP role mapping (#41).

### Fixed

- Front-channel logout keeps its `frame-ancestors <issuer origin>` policy under laravel-http-basics' strict CSP profile, which replaced it with `frame-ancestors 'none'` and blocked the IdP's iframe (#151).
- Long display claims no longer fail sign-in on strict databases. Link-time `name` and `preferred_username` snapshots retain up to 1024 characters. Default JIT provisioning fits the name to Laravel's 255-character host column.
- ID-token `acr` values longer than 255 characters or containing a NUL are ignored with a warning before step-up, MFA or persistence.
- Auto-link and JIT email lookups treat wildcard characters in verified email addresses as literal characters.

### Added

- Root `llms.txt` and a README "what / who / not for" section so agents, GitHub and Packagist share one description.
- The back-channel logout `429` (rejection budget used up) sends `RateLimit-Policy` and `RateLimit` (draft-ietf-httpapi-ratelimit-headers-12, policy `"oidc-backchannel-logout"`) next to `Retry-After`, as `qiick/laravel-http-basics`' throttle does on API routes. The body is unchanged.
- `Export\OidcExporter` exports one person's OIDC data (identities and attributable logout revocations) for GDPR access and portability requests, mirroring `OidcEraser` (fleet rule F37, #157).
- Releases attach an attested source archive and CycloneDX SBOM (build provenance, verifiable with `gh attestation verify`; fleet rule F36, #157).
- Schedule logout revocation pruning hourly when OIDC is enabled, and support `--dry-run` to preview eligible rows.
- `oidc.migrations.load` / `OIDC_MIGRATIONS_LOAD` (default `true`) turns off loading the package migrations, for apps that publish them (#156); the variable follows the fleet's `<PACKAGE>_MIGRATIONS_LOAD` name.

### Changed

- Require PHP 8.4 or later.

- **Schema (pre-RC freeze):** `user_identities.format_version` is now `schema_version`; `provider_key` is never `NULL` (`'default'`) and joins the per-user unique key (`user_id`, `issuer`, `provider_key`) while (`issuer`, `subject`) stays unique; `created_at` / `updated_at` are never `NULL`; `issuer`, `subject`, `provider_key`, `sid`, `sub` and `jti` use the NO PAD binary collation on MySQL (`utf8mb4_0900_bin`) and MariaDB (`utf8mb4_nopad_bin`); every date column is `DATETIME` instead of MySQL `TIMESTAMP` (2038).
- Cache keys carry a format version segment (`oidc:v1:…`).
- `docs/public-api.md` marks every `Contracts\*Contract` as implemented by the app: adding a method or parameter to one is a major change, and new capabilities come as new interfaces. The previous sentence said adding a method was not breaking.
- Config keys say what they do and durations carry their unit: `only` → `sso_only`, `jit` → `provision_users`, `roles.organization` → `roles.organisation`, `*_ttl`, `leeway`, `timeout` and `jwks_refetch_cooldown` take `_seconds`, `backchannel_logout.rate_limit` → `rejected_requests_per_minute`. Move the old `OIDC_ONLY` and `OIDC_JIT` values to application settings through `SsoSettingsContract` (#156).
- The commands moved to `Console\Commands`, the provider registers one feature per method, front-channel logout runs in `FrontChannelLogoutService`, and comments explain the implementation. No behaviour changes (#156).
- Pint now requires a blank line before control-flow statements (#156).
- `SECURITY.md` names the supported lines with an end date column (the `1.x` date is set in the `1.0.0` release), how security updates ship, and that every published advisory carries a CVE ID (fleet rules F38 and F41, #157).
- Two decisions record what `1.0.0` freezes as it is: the export returns the two table stores with scalar-or-`null` cells and not the eraser's `cleartext:` and `cache:` counters, and no public name is renamed ([export stores](./docs/decisions/2026-12-17-export-covers-table-stores.md), [public names](./docs/decisions/2026-12-17-public-names-frozen-at-1-0.md)).
- `REUSE.toml` lets a file's own SPDX header win over the catch-all entry (`closest`), and pull request titles accept the `security` type (fleet rules F44 and F45, #157).

### Removed

- The beta names of the renamed config keys and environment variables are no longer read. A published config or an environment that sets one stops the boot with the current name, and `FakeIdentityProvider::fake()` refuses them in its overrides. `OidcServiceProvider::DEPRECATED_CONFIG_KEYS` and `withCurrentKeyNames()` are gone.

## [1.0.0-beta.9] - 2026-11-27

### Upgrade notes

- **IdP MFA requires explicit trust.** Before deploying with `oidc.mfa.required` enabled, configure the exact signed `amr` or `acr` values the IdP emits, or make a usable local challenge available. See the [Signaculum upgrade example](./UPGRADING.md#100-beta9-from-100-beta8) and run `php artisan oidc:check` (#42).
- Update `qiick/laravel-outbound` with OIDC. The public HTTP stack factory requires Outbound `v0.2.0-beta.4` or a compatible `1.x` release (#110). While using the Outbound beta on a stable-only Composer project, require the beta explicitly in the root project.
- Databases migrated with beta.8 already have the schema beta.9 uses. If upgrading from an earlier beta, follow the [database steps in UPGRADING.md](./UPGRADING.md#from-any-beta-to-100-beta9-in-one-pass).

### Security

- SSO preserves a user's voluntarily enabled Fortify TOTP. Trust in IdP MFA is off by default, and a required local challenge refuses the login if it cannot start. A refused JIT login rolls back provisioning and database role changes (#42).
- Back-channel logout limits rejected requests per sender IP while accepting valid signed requests during bursts. Front-channel notices deduplicate active revocations and refresh them after expiry, using the existing replay index (#83).

### Added

- `oidc:check` validates the active OIDC configuration for deployments and reports unusable MFA settings with a non-zero exit status.

### Changed

- The package declares the Illuminate components it imports directly (#33).
- CI uses the shared compatibility matrix, checks Composer advisories and verifies erasure and per-class mutation coverage. Real-transport tests own their PHP server processes and fail when no tests are discovered.

### Fixed

- Older published configuration files and caches fill missing nested defaults, preserve explicit overrides and fail at boot with the key and expected type for invalid settings (#85).

### Documentation

- The public API inventory, security checklist and dated package decisions use the canonical paths and describe the package's logout and MFA trust boundaries (#81).

## [1.0.0-beta.8] - 2026-11-26

### Upgrade notes

- Recreate the package tables to pick up nullable identity ownership and the logout replay fingerprint. Durable revocations cover the app's configured session lifetime, within a configurable ceiling that defaults to 30 days. Schedule logout pruning hourly. See [UPGRADING.md](./UPGRADING.md#100-beta8-from-100-beta7).
- Keep `OIDC_ALLOW_PRIVATE_HOSTS=true` if the IdP is on a private network.

### Added

- The fleet-standard `OidcEraser` explicitly deletes or anonymises OIDC identity and attributable logout data and reports aggregate counts after commit (#84).

### Fixed

- Private IdPs work with `OIDC_ALLOW_PRIVATE_HOSTS=true` on `qiick/laravel-outbound` v0.2.0-beta.2. Private hosts are blocked by default, and cloud metadata stays blocked with the opt-in enabled (#104).
- Apps with OIDC disabled can boot with a local session lifetime longer than the OIDC retention ceiling. The runtime check ends OIDC sessions when the ledger cannot cover their configured lifetime. Erasure reports count retained, unattributable SID cache entries with the `cache_ttl` reason.

## [1.0.0-beta.7] - 2026-11-25

### Upgrade notes

- **Read `UPGRADING.md`, "From any beta to 1.0.0-beta.7, in one pass".** In short: recreate the package tables, register `{APP_URL}/auth/oidc/logged-out` at the IdP, point `oidc.cache.store` at a store every app server shares, schedule `oidc:prune-logout-revocations`, run `oidc:configure`.
- **`qiick/laravel-outbound` `^0.2` is accepted besides `^0.1`** (`^0.1 || ^0.2`), so an app can take outbound 0.2. Outbound 0.2 has its own upgrade notes (its webhook tables, stricter config validation, Guzzle 7.12 or later); the parts this package uses (`RemoteUrlGuard`, `PinnedHttpClient`, `UrlGuardOptions`) behave the same, and CI runs the suite on both lines.
- **`oidc:import-legacy-subjects` takes the issuer from the bound `ProviderConfigurationRepositoryContract`, not from `oidc.issuer`, and needs `--issuer` while SSO is not configured.** An app with database settings no longer stamps imported identities with a stale config issuer that logins never use (#38). A deploy step that ran the import with SSO still off adds `--issuer`.
- `SessionRevocationService` takes the clock leeway as a fourth constructor argument (`leewaySeconds`); the service provider passes `oidc.id_token.leeway`. `GET /auth/oidc/logged-out` is throttled to 60 requests a minute.
- **Each login `state` is now consumed on `oidc.cache.store` (the app's default store when null).** With several app servers that store must be shared (database, redis); the array driver makes every SSO callback fail outside the app's tests, and `oidc:configure` reports it as a failure. `AuthorizationCodeFlowService` takes two more constructor arguments (`cache`, `isArrayCacheAllowed`); the service provider passes them.
- **A login that asked for an `acr` (`oidc.mfa.request_acr_values`, `acr_values` or the `claims` parameter) and got none of the requested values no longer counts as MFA, even with `amr=mfa`**: the app's second factor runs (or, with `oidc.mfa.require_requested_acr`, the login is refused).
- `AuthorizationCodeFlowService` takes two more constructor arguments (`leewaySeconds`, `isRequestedAcrRequired`); the service provider passes them, an app that builds it by hand must too. `redirect()` throws `InvalidArgumentException` for a `max_age` that is not a whole number of seconds, 0 or more.
- `IdentityProviderHttpService::UnlimitedTimeoutSeconds` is removed (the class is internal); `oidc.http.timeout = 0` still means a 24-hour ceiling.
- **Register `{APP_URL}/auth/oidc/logged-out` at the IdP as a post-logout redirect URI.** It is the new default `oidc.post_logout_redirect_uri`; `oidc:configure` prints it. See `UPGRADING.md`.
- `IdentitySessionService::PENDING_SECONDS` is removed; the pending SSO identity still waits ten minutes for the app's second factor.
- **Recreate beta databases (`php artisan migrate:fresh`).** `user_identities` now has a unique `(user_id, issuer)` key instead of a plain index. A database that already holds two identities of one issuer for the same user cannot take the new key; keep one of them before recreating.
- `RoleMappingService::ALWAYS_FORBIDDEN_ROLES` is removed (the class is internal); `super-admin` is still never granted or revoked by role mapping.
- `JwtValidatorService::SUPPORTED_ALGORITHMS` is replaced by `JwtValidatorService::supportedAlgorithms()`, with the same list.

### Security

- A blank two-factor secret (an `AsStringable` cast of an empty or whitespace string, an empty array) no longer counts as a second factor: break-glass detection could otherwise treat a user without TOTP as protected. The Fortify challenge and the break-glass policy now share one check, which still counts any other cast value as a secret (fail closed).
- A back-channel logout row is kept until the token's `exp` plus the larger of 120 seconds and `oidc.id_token.leeway`: with a leeway above two minutes, pruning could delete the row while the validator still accepted the token, letting a replay through. A fractional `exp` is rounded up instead of being ignored (the row then lived only the revocation lifetime).
- The authorization response `state` is single-use across requests and servers (RFC 6749 §10.12, RFC 9700 §4.7): the callback consumes it with an atomic add on the OIDC cache store before the code exchange. Removing it from the session alone let two parallel callbacks that loaded the session before either saved it both pass the check, leaving only the IdP's single-use code to stop the second. A cache that does not answer refuses the login (fail closed).
- RP-initiated logout sends a random `state` and the new return route `GET /auth/oidc/logged-out` (`oidc.logged-out`) checks it against a ten-minute HttpOnly, SameSite=Lax cookie (Secure over https) before redirecting to `oidc.logout.redirect_to`, taken from config only (standards review S7). A missing or wrong state is logged and still redirects. An explicit post-logout URI skips the check.
- A signed token whose payload holds a number JSON cannot carry back (`exp: 1e999`) is refused as an invalid token instead of failing with a 500.
- A cached JWKS that published the token's `kid` twice no longer blocks logins until `oidc.cache.jwks_ttl`: the set is refetched once per refetch cooldown, so logins recover as soon as the IdP fixes it.
- `sub`, `sid` and `jti` longer than 255 characters are refused in back-channel and front-channel logout, and `oidc:import-legacy-subjects` reports such a legacy subject as a conflict, instead of MySQL truncating or refusing the value (OIDC Core 2 caps `sub` at 255).
- The `id_token` kept in the session for RP-initiated logout is encrypted with the app key (standards review S6). The session payload moves to `format_version` 2; version 1 payloads written by beta.6 are still read, so upgrading signs nobody out, and are rewritten encrypted the first time they are read. A pending identity that no longer reads when the app's second factor completes ends the session instead of signing the user in without back-channel coverage. A version 2 `id_token` that does not decrypt ends the session (fail closed). Rotating `APP_KEY` without listing the old key in `APP_PREVIOUS_KEYS` therefore signs SSO users out.
- A `sub`-only back-channel logout received while the app's second factor was pending no longer stops matching once the challenge completes: promotion keeps the callback time as the session's `authenticated_at`.
- Auto-link can no longer link one user to two identities of the same issuer under concurrent callbacks: unique `(user_id, issuer)` decides and the loser is refused with `linked_to_another_identity`. `oidc:import-legacy-subjects` reports such a user as a conflict instead of failing on the key.
- `aud` shaped as a JSON object is refused in `id_token` and `logout_token` (OIDC Core §2: a string or an array of strings).
- RSA keys shorter than 2048 bits are refused for every RSA algorithm (RFC 7518 §3.3 and §3.5); php-jwt checked it for `RS*` but not for `PS256`.
- `PS256` signatures must use a salt as long as the hash (RFC 7518 §3.5): phpseclib accepts any salt length by default, so validation turns that off for the duration of the check and restores the previous setting.
- An EC key verifies only the algorithm of its curve: `ES256` on P-256, `ES384` on P-384 (RFC 7518 §3.4).
- A token with a `crit` header is refused, since the package understands no JWS extension (RFC 7515 §4.1.11).
- A JWKS that publishes the token's `kid` twice for the same key type is refused instead of using the first key.
- A JWKS key with `key_ops` is used only when it lists `verify` (RFC 7517 §4.3).
- `aud` shaped as a JSON object is refused in `id_token` and `logout_token` (OIDC Core §2: a string or an array of strings), including an object with numeric keys such as `{"0": "client"}`, which decodes to a PHP list: the JSON type is checked before decoding to arrays.
- The loser of two concurrent first logins of the same (issuer, `sub`) signs in as the user the winner linked, instead of being refused with a wrong reason (`linked_to_another_identity` or `account_not_linked`). An inactive user is still refused.
- `oidc:import-legacy-subjects` inserts with `insertOrIgnore`, so a login that links the user or the `sub` during the import is reported as already linked or as a conflict instead of failing the command.
- The logout revocation cache now expires with the row it mirrors (an absolute expiry instead of a computed TTL), and every cache path is covered by tests, so `SessionRevocationService` needs no mutation-testing exemptions.

### Added

- Concurrency tests with two real processes and database connections (`tests/Concurrency`, run on PostgreSQL, MySQL and MariaDB, skipped on SQLite): a `jti` delivered twice at once is stored once, two first logins of one `sub` provision one user, two subjects racing to auto-link one user link only one, and two logins meeting an unknown `kid` refetch the JWKS once.
- `DiscoveryDocumentData` carries the IdP's advertised capabilities: front-channel and back-channel logout (with their session flags), `acr_values_supported` and `claims_parameter_supported`. Absent or malformed values take the spec default (`false`, or `null` for the list); a discovery document cached by an older release still loads (standards review S5).
- `oidc:configure` warns when the IdP does not advertise back-channel logout with `sid`, front-channel logout with `iss` and `sid` while it is on, or a requested `acr` value, and its JSON report lists the capabilities under `identity_provider_capabilities`.
- `oidc:configure` lists `frontchannel_logout_uri` among the URIs to register when `oidc.frontchannel_logout.enabled` is on, explains that the IdP client needs `frontchannel_logout_session_required`, and fails when the flag is on but the route is not registered (standards review S3).
- `phpseclib/phpseclib` (`^3.0.58`) is a dependency, so `PS256` `id_token`s are verified instead of always failing closed: `firebase/php-jwt` needs it for RSASSA-PSS, and the package already listed `PS256` as supported. `firebase/php-jwt` now needs `^7.1.1`, the first release with PS256.
- The fake IdP signs with P-384 keys (`rotateSigningKey(keyType: 'EC', curve: 'P-384')`) and publishes them for `ES384`; every supported algorithm now has an end-to-end verification test.
- `OidcLogoutReceivedEvent` (channel, issuer, subject, SHA-256 of `sid`) is dispatched for every stored back-channel and front-channel logout, so products can log it (standards review S8). `SessionRevocationService` takes the event dispatcher as a third constructor argument; the service provider passes it. The event is dispatched after the revocation is stored and cached; a listener that throws is logged and does not fail the logout.
- `oidc.mfa.max_age` (and a per-login `max_age` passed to `redirect()`) is sent as `max_age`; the id_token must then carry `auth_time` no older than max_age plus the leeway (OIDC Core 3.1.2.1, 3.1.3.7 step 13). `ProviderConfigurationData` gains a trailing optional `maxAge` (standards review S2).
- The `acr` a login asked for (`acr_values` or the `claims` parameter) is checked against the id_token: a missing or other `acr` counts as "MFA not proven" (the app's second factor runs), or refuses the login with `oidc.mfa.require_requested_acr`. `AuthenticatedIdentityData` gains a trailing optional `isRequestedAuthenticationContextMet` (standards review S2).
- `oidc:configure` warns when `app.timezone` is not `UTC`, and the README documents that the package's timestamps are UTC (standards review M7).

### Changed

- `oidc:configure` warns on the array cache store when `APP_ENV` is `testing` (the only case the callback accepts it) and on the file store, which each app server keeps to itself.
- The back-channel logout `jti` cache pre-check is removed: the unique `(issuer, jti)` key already refuses a replay with the same answer, so the pre-check only duplicated it. `BackChannelLogoutService` no longer takes a cache store.
- A role claim that mixes role names and Zitadel-style role keys (`["admin", {"member": {…}}]`) now maps both instead of only the names. A string value under a string key (`{"display": "admin"}`) is no longer read as a role name.
- `FortifySecondFactorChallengeService` takes the Fortify class and two-factor trait names as trailing optional constructor arguments (defaults unchanged), so the default challenge is tested without Fortify installed.

### Fixed

- `oidc:import-legacy-subjects --dry-run` works before the package migration: without the `user_identities` table it counts every subject as new and says so. A real import still needs the table and now fails with a clear message instead of a database error (#39).
- The RP-initiated logout state cookie is scoped to the return route as the browser sees it, so an app served under a sub-path (`APP_URL=https://host/app`) gets it back instead of logging a mismatch on every logout.
- Front-channel logout answers 400 instead of 500 when an app repository says SSO is enabled but cannot build its configuration.
- `GET /auth/oidc/logged-out` is rate limited like front-channel logout, so an unauthenticated client cannot flood the log with state-mismatch warnings.
- A login whose id_token and userinfo carry no email is refused with the new reason `email_not_released` ("the identity provider did not share an email address") instead of `email_missing`, which now means only an email that is not valid. The userinfo call stays the documented path for IdPs such as Signaculum that release the profile and email claims at userinfo only (OIDC Core 5.4); the `oidc.userinfo` config comment says so (#64).
- A `config/oidc.php` published before a nested key existed (for example `http.connect_timeout`, `http.max_response_bytes` or a new `mfa.*` key) now gets the package default for that key: the service provider merges the defaults into nested arrays, since Laravel's `mergeConfigFrom()` fills only top-level keys. Lists such as `scopes` stay the app's own.
- `oidc:configure` treats an `http://[::1]` redirect URI as local instead of warning about plain http on a public host.

### Documentation

- `UPGRADING.md` covers every beta: a one-pass path from any beta to beta.7, then what each version from beta.1 on asks of an app.
- README: a threat model section (what the package defends against and what it leaves to the app and the IdP) and the list of fields for an app's settings UI, basic and advanced, with where each one is read (standards review S10).
- `docs/public-api.md` lists `oidc.mfa.max_age`, `oidc.mfa.require_requested_acr`, `oidc.logout.redirect_to` and the `oidc.logged-out` route; `JwksService`, `JwtValidatorService`, `BackChannelLogoutService`, `IdentitySessionService`, `IdentitySessionData`, `MultiFactorClaimService` and `Models\Concerns\GuardsIdByDefaultTrait` are marked `@internal`; an architecture test fails when a class is neither listed nor internal; the README links the page.
- `docs/security-checklist.md`: every security check with a stable ID (`SEC-01` …), the spec section behind it and the tests that prove a bad value is refused.
- `docs/public-api.md` lists the public API that 1.0.0 freezes (classes, config keys, env vars, routes, commands, events, tables) and the deprecation policy; internal classes carry `@internal`.
- README brought up to beta.6: version, the `oidc_logout_revocations` table as the source of truth with the prune schedule, front-channel logout setup, `oidc.routes.except`, and the supported `id_token` algorithms.
- Dependency register `docs/dependencies.md`: one row per runtime `composer.json` `require` entry with constraint rationale, usage, maintainer, license, known risk and an in-package exit plan.

## [1.0.0-beta.6] - 2026-11-22

### Upgrade notes

- **Requires `qiick/laravel-outbound:^0.1`.** Server-side IdP calls (discovery, JWKS, token, userinfo) now go through outbound's `RemoteUrlGuard` and `PinnedHttpClient`. The local `RemoteUrlGuardService` is removed. Public config keys are unchanged: `oidc.http.allow_private_hosts` / `OIDC_ALLOW_PRIVATE_HOSTS` still allow private hosts and plain http together; cloud metadata stays blocked. Optional `oidc.http.max_response_bytes` / `OIDC_MAX_RESPONSE_BYTES` (default 1 MiB) caps IdP response bodies. `oidc.http.timeout=0` still means no practical limit; optional `oidc.http.connect_timeout` defaults to 10s. See `UPGRADING.md`.
- **Recreate beta databases (`php artisan migrate:fresh`).** The package is not stable yet, so schema changes edit or add `create_…` migrations instead of forward alters. This release:
  - enriches `2026_11_05_000000_create_user_identities_table` with public id, link/email snapshots, last-login auth metadata, `format_version` and `metadata` (#57);
  - adds `2026_11_22_000000_create_oidc_logout_revocations_table` for durable back-/front-channel logout `jti` storage (#60).
  Existing installs that already ran an older create migration will not pick up those columns or the new table from a plain `migrate`. Fresh installs are fine. Apps that published the migrations (`vendor:publish --tag=oidc-migrations`) publish again after updating.

### Added

- Enriched `user_identities` create migration and model casts for public id, link method, email/username/name snapshots, last-login `auth_time` / `acr` / `amr` / `id_token` alg, `format_version` and `metadata` (#57).
- SSO login writes those identity columns and calls `UserClaimSynchronizationContract` after role mapping (#58).
- Versioned SSO session payload (`format_version` 1 with `acr` / `amr` / `auth_time`); unknown versions fail closed and end the local session (#59).
- Durable `oidc_logout_revocations` store: unique `(issuer, jti)`, fail-closed table reads, cache as accelerator only, `oidc:prune-logout-revocations` (#60).
- `at_hash` validation against the access token when present on the `id_token` (OIDC Core 3.1.3.8 / 3.2.2.9) (#61).
- `oidc.routes.except` to skip selected package routes, and optional `GET …/frontchannel-logout` behind `oidc.frontchannel_logout.enabled` (#62).
- Real-transport Pest group against `php -S` on Guzzle 7 and 8 (CI job `real-transport`).
- Per-class mutation gate for `IdentityProviderHttpService`, `DiscoveryService` and `OidcOutboundStackFactory` (≥95%, no `--covered-only`).

### Changed

- **SSRF and pinned HTTP are delegated to `qiick/laravel-outbound`.** Behaviour is not loosened: every previous SSRF refusal remains a refusal, CONNECT_TO pinning remains, redirects stay off on the IdP path, and outbound adds response size limits plus cross-origin redirect credential stripping when redirects are opted in (tests cover the wire). OIDC builds its own guard / client privately so `OutboundServiceProvider` cannot override IdP SSRF or timeouts. NAT64, 6to4 and Teredo are always blocked (see `UPGRADING.md`).

## [1.0.0-beta.5] - 2026-11-22

### Upgrade notes

- **The case-sensitive identity key is now part of the create migration.** `2026_11_18_000000_make_user_identity_keys_case_sensitive` is folded into `2026_11_05_000000_create_user_identities_table`, which now creates `issuer` and `subject` with `utf8mb4` / `utf8mb4_bin` on MySQL and MariaDB directly. The package is not stable yet, so its schema changes edit the create migration instead of adding new ones. The final schema is unchanged.
  - **Fresh installs** get the same schema in one migration.
  - **Existing databases that already ran beta.2 to beta.4** already have that schema. The `migrations` table keeps a row for the removed file, which is harmless. Delete that row, or recreate the database (`migrate:fresh`), to keep `migrate:status` clean.
  - **Apps that published the migrations** (`vendor:publish --tag=oidc-migrations`) delete the published `2026_11_18` file and publish again.

## [1.0.0-beta.4] - 2026-11-20

### Security

- **The Alibaba Cloud (`100.100.100.200`) and Oracle Cloud (`192.0.0.192`) instance metadata addresses stay blocked with `OIDC_ALLOW_PRIVATE_HOSTS=true`.** Both fall in ranges the guard already blocks by default, but opting into a private-lab IdP made them reachable: a discovery document, issuer URL or resolver answer naming either address could reach the metadata service. Every spelling the guard canonicalises is covered too — decimal, octal, hex, short, trailing-dot, IPv4-mapped and IPv4-compatible forms. Legitimate IdP endpoints are unchanged. Mirrors qiick-io/signaculum-core#190.

## [1.0.0-beta.3] - 2026-11-19

### Upgrade notes

- **Outbound IdP URLs that are not a hostname or dotted-decimal / canonical IP are now refused.** Decimal, octal, hex and short IPv4 spellings (`2852039166`, `0251.0376.0251.0376`, `0xa9.0xfe.0xa9.0xfe`, `169.254.43518`), a trailing root dot on an address (`169.254.169.254.`), and a bracketed host that is not a valid IPv6 literal are rejected before any request. Legitimate discovery, token, JWKS, userinfo and end-session URLs are unchanged. With `OIDC_ALLOW_PRIVATE_HOSTS=true`, a hostname that neither DNS nor the system resolver can answer is also refused (previously authorised unpinned). Cloud metadata stays blocked even when private hosts are allowed, including when a name resolves to `169.254.169.254` / `fd00:ec2::254`.

### Security

- **Every server-side IdP call is pinned to one address the SSRF guard checked**, through `CURLOPT_CONNECT_TO` `::ADDRESS:PORT`, never `CURLOPT_RESOLVE`. `filter_var()` rejects alternate IPv4 spellings that curl and `inet_aton(3)` still read as addresses (for example `2852039166` = `169.254.169.254`); with the old pin those hosts went out unpinned or with a RESOLVE entry curl ignores, so a lab setting or a resolver that answers could reach the metadata service. The guard now reads IPv4 the way curl does, canonicalises IPv6 and IPv4-mapped/compatible forms, refuses unresolved names, and pins every authorised destination. Ported from qiick-io/signaculum-core#189.

## [1.0.0-beta.2] - 2026-11-18

### Upgrade notes

- **Run `php artisan migrate` after updating.** The new migration `2026_11_18_000000_make_user_identity_keys_case_sensitive` changes `user_identities.issuer` and `subject` to `utf8mb4` / `utf8mb4_bin` on MySQL and MariaDB; on PostgreSQL and SQLite it does nothing. The `2026_11_05` create migration is unchanged, because beta.1 is released and migrations are forward-only. An app that published the migrations (`vendor:publish --tag=oidc-migrations`) publishes again to get the new file. The change cannot fail on existing rows: the old case-insensitive unique index could never hold two keys that differ only in case.
- **A beta.1 install on MySQL or MariaDB should check its links after migrating.** Before this release, a login whose `sub` differed only in case from a linked one signed in as that linked user, and an auto-link or JIT login for such a `sub` failed on the unique index. Nothing in the table records that this happened, so compare `user_identities` with the IdP's users if an IdP issues mixed-case subjects.
- **An `id_token` or `logout_token` whose `sub` has leading or trailing whitespace is now refused** (logged as `OIDC login failed: id_token [sub] has leading or trailing whitespace.`). No standard IdP issues one; a user linked under such a `sub` cannot sign in until the identity is relinked.

### Security

- **The identity key (`issuer`, `sub`) is now compared case-sensitively on MySQL and MariaDB.** `user_identities.subject` was a plain `string` column, so it took the table's collation, which is case-insensitive in every usual setup: Laravel's default `utf8mb4_unicode_ci`, or the server default (`utf8mb4_0900_ai_ci` on MySQL 8.4, `utf8mb4_general_ci` on MariaDB 10.11). An OIDC `sub` is opaque and case-sensitive (OIDC Core 2), so two subjects of one issuer that differ only in case were one identity: the login of `abcsubject` signed in the user linked to `AbcSubject`, and the unique index refused to store the second identity. A forward migration sets the binary collation `utf8mb4_bin` on `issuer` and `subject` for the MySQL family. Found by the adoption in qiick-io/excubia-app#357.
- **A `sub` with leading or trailing whitespace is refused** where it enters the package, in the `id_token` and in the `logout_token`. `utf8mb4_bin` is PAD SPACE on both engines, so `AbcSubject ` still equalled `AbcSubject` after the collation change; the NO PAD binary collations have a different name on each engine, so the portable fix is to refuse the `sub` before any lookup, on every database. The refusal goes through the usual `InvalidTokenException` path, which logs a warning.

### Added

- CI runs the Pest suite on MySQL 8.4, MariaDB 10.11 and PostgreSQL 17 as well as SQLite (job `databases`); the test case uses the connection named by `DB_CONNECTION` in the process environment.

### Fixed

- **Security: the back-channel logout check now runs before `auth`, not after.** The service provider appended `EnsureOidcSessionIsActiveMiddleware` to the `web` group, but Laravel's middleware priority list reorders a group and places anything it does not name after everything it does — and `AuthenticatesRequests` is named. So `auth` ran first, and the first request after a back-channel logout passed `auth` as an authenticated user and reached the controller with a session the identity provider had already ended. The middleware is now inserted with `addToMiddlewarePriorityBefore(AuthenticatesRequests::class, …)`: after `StartSession`, which it needs in order to see the SSO identity, and before `auth`, which its own contract requires. Two regression tests pin it — a route behind `auth`, and the resolved order `StartSession < check < auth`. Found by the first real adoption of the package (qiick-io/instituta-core#355), which had worked around it in its own `bootstrap/app.php`; that workaround can be removed (#35).

### Changed

- `composer.json` no longer carries a hardcoded `"version"`. Packagist derives the version from the git tag, so the field was redundant and would have been able to disagree with a later tag with no test objecting (#31).
- The qiick standards pack is pinned to **app-ui v0.9.0** instead of tracking its `develop` branch. A drift check that follows a moving branch passes because the target moved, not because the repository is aligned (#34).


## [1.0.0-beta.1] - 2026-11-16

First public beta of `qiick/laravel-oidc`: a generic OpenID Connect client for Laravel 12 and 13 (PHP `^8.3`).

### Upgrade notes

- **First install:** `composer require qiick/laravel-oidc:^1.0@beta`, then `php artisan vendor:publish --tag=oidc-config`, `php artisan migrate`, and `php artisan oidc:configure`. Prefer `@beta` until `1.0.0` is tagged.
- **`oidc.mfa.acr_values` defaults to `['urn:qiick:loa:mfa']`.** Apps that relied on an empty list (accepting no `acr`) and only checked `amr` are unchanged in practice when Signaculum always sends `amr`. To ignore Signaculum `acr`, set `acr_values` back to `[]`.
- **Auto-link is off by default.** Existing apps that relied on always-on email linking must set `OIDC_AUTO_LINK=true` (or the equivalent settings key) after adopting the package, or import identities with `oidc:import-legacy-subjects`.
- **Verified email is required by default.** For Entra ID (no `email_verified`), set `oidc.require_verified_email` to `false` for that provider.
- **SSO does not set a remember-me cookie** (`oidc.remember` defaults to `false`). Enable only if you accept cookies that outlive IdP logout.
- **SSO does not skip app 2FA.** When the app requires a second factor and the `id_token` has no accepted `amr`/`acr`, the package hands over to the app's challenge (Fortify by default).
- **Migrating from the copied Socialite client:** follow [`docs/MIGRATION.md`](./docs/MIGRATION.md).

### Changed

- Default `oidc.mfa.acr_values` is `['urn:qiick:loa:mfa']` so Signaculum MFA `acr` counts without extra config (pairs with signaculum-core #69). `urn:qiick:loa:pwd` is password-only and is not accepted as MFA.
- Documented L4 defaults (Decision Luca, 2026-11-13): `oidc.auto_link` off, `oidc.require_verified_email` on with per-provider opt-out, no remember-me for SSO, and 2FA after SSO via the app challenge when `amr`/`acr` are missing.

### Added

- Signaculum end-to-end Pest group (`signaculum`) and fixtures under `tests/Fixtures/signaculum/` (CI job `signaculum`, L2).
- Zitadel end-to-end Pest group (`zitadel`) and fixtures under `tests/Fixtures/zitadel/` (Docker `start-from-init` with Postgres, Management API seed; CI job `zitadel`, L3). Role mapping accepts Zitadel's map-shaped `urn:zitadel:iam:org:project:roles` claim (keys are role names).
- Signaculum wire-contract fixtures for discovery and `logout_token` claims aligned with `signaculum-core/docs/oidc-profile.md` (L1).
- Package skeleton: auto-discovered `OidcServiceProvider`, publishable `config/oidc.php` (tag `oidc-config`) with the env vars `OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_BUTTON_LABEL`, `OIDC_JIT`, `OIDC_AUTO_LINK` and `OIDC_ONLY`; Pest + Testbench, Pint, PHPStan at level max, an architecture test.
- Protocol layer (#2): discovery with exact issuer match, PKCE `S256` and code-flow checks, cached for 6 hours; the authorization code flow with PKCE `S256`, `state` and `nonce` (pending logins in the session, single use, 10 minutes, up to 5 tabs), RFC 9207 `iss` check, `client_secret_basic`, `client_secret_post` and public clients; `id_token` validation (asymmetric `alg` allowlist, JWKS signature with cached keys and a rate-limited refetch on an unknown `kid`, `iss`, `aud` with trusted extra audiences, `azp`, `exp`, `iat`, `nbf`, `sub`, `nonce`).
- SSRF guard ported from Externa for every server-side IdP call (https only, no private, loopback, CGNAT or metadata addresses, DNS pinning, no redirects), with the Docker settings `OIDC_DISCOVERY_BASE`, `OIDC_SERVER_ORIGIN` and `OIDC_ALLOW_PRIVATE_HOSTS`.
- `ProviderConfigurationRepositoryContract`, so an app can serve the settings from its database.
- `Qiick\Oidc\Testing\FakeIdentityProvider`: an in-memory IdP for tests, in this package and in the apps.
- Userinfo (#3): fetched after the code exchange with the access token, `sub` must match the `id_token`, claims merged under the signed `id_token` claims; `oidc.userinfo` turns it off.
- RP-initiated logout (#3): `IdentitySessionService` keeps the SSO identity (issuer, `sub`, `sid`, `id_token`) in the session; `RpInitiatedLogoutService::endSessionUrl()` builds the `end_session_endpoint` URL with `id_token_hint`, `client_id` and `post_logout_redirect_uri` (`oidc.post_logout_redirect_uri`).
- Back-channel logout (#3): `POST /auth/oidc/backchannel-logout` (`oidc.routes.*`) validates the `logout_token` (shared JWT checks, logout `events`, no `nonce`, `sub` or `sid`, single-use `jti`) and records it; `EnsureOidcSessionIsActiveMiddleware`, appended to the `web` group, ends the matching local sessions on their next request (`oidc.backchannel_logout.revocation_ttl`).
- SSO login (#4): `user_identities` table keyed by (`issuer`, `subject`) and the `UserIdentity` model; `UserLinkingService` (linked identity, per-provider auto-link by verified email, JIT with `oidc.allowed_domains`, inactive users refused, `LoginRefusedException` with `LoginRefusalReasonEnum`); `UserProvisioningContract` with an Eloquent default; `OidcLoginService` (default guard, session regenerated, identity kept for logout, remember-me only with `oidc.remember`); routes `oidc.redirect` and `oidc.callback`; events `OidcIdentityLinkedEvent`, `OidcUserProvisionedEvent`, `OidcLoginSucceededEvent`; config `require_verified_email`, `allowed_domains`, `remember`, `home`, `login_url`, `users.*`, `routes.middleware`.
- Back-channel logout cycles the remember token of the linked user (#4), so a remember-me cookie cannot outlive the logout.
- Role mapping (#5): `RoleMappingService` maps the IdP roles (Signaculum `orgs` for the configured `organization`, or a flat role claim at any path) to app roles at every login, before the user is signed in. Only roles named in `oidc.roles.map` are granted or revoked; `super-admin` and `oidc.roles.forbidden` are never granted; without the claim, local roles stay as they are. `RoleSynchronizationContract` with a spatie/laravel-permission default.
- MFA through `amr` / `acr` (#5): when the app requires 2FA (`SecondFactorChallengeContract`, default `oidc.mfa.required`) and the `id_token` shows no accepted `amr` (`oidc.mfa.amr_values`, default `mfa`) or `acr`, the callback hands over to the app's challenge (Laravel Fortify by default); `PromotePendingIdentityListener` completes the SSO session on the following `Login` event. `amr`, `acr` and the other protocol claims are no longer taken from userinfo. `oidc.mfa.request_acr_values` sends `acr_values`. `OidcLoginService::login()` now returns the challenge response or `null`.
- SSO-only mode (#6): `SsoOnlyModeService` (active only while SSO is configured), `canUseLocalLogin()` for app login callbacks, `loginOptions()` for the login page (password form hidden unless `?local=1`); `EnforceSsoOnlyListener` refuses password logins through `Auth::attempt()`; `BreakGlassPolicyContract` with a default of `oidc.break_glass.roles` plus a confirmed second factor.
- `php artisan oidc:configure` (#6): checks settings, discovery, end session, algorithms, JWKS, client, redirect URI and (SSO-only) the break-glass account; prints the URIs to register at the IdP; `--json`, `--write-env`; exit code 1 on any failure.
- Laravel Boost guidelines for agents that set the package up (#6).
- `php artisan oidc:import-legacy-subjects` (#7): copies `users.oidc_sub` into `user_identities` with the configured issuer; idempotent, `--dry-run`, conflicts reported and never moved.
- End-to-end tests against Keycloak 26 (#7): login through the real login form (PKCE, RFC 9207 `iss`, `id_token`, userinfo, JIT, realm-role mapping), RP-initiated logout ending the Keycloak session, a wrong client secret, and `oidc:configure`; CI job `keycloak`, group `keycloak` excluded from the default run.
- `docs/MIGRATION.md` (#7): step-by-step migration of Externa and Excubia App from their copied Socialite client.
- `AuthenticatedIdentityData::personName()` and `PersonNameData` (#13): given and family name from `given_name` / `family_name`, or from `name` split with the last word as the family name, for apps with `first_name` / `last_name` columns (agreed with Signaculum, whose `profile` scope now sends `given_name`, `family_name` and `locale`). The default JIT provisioning falls back to `given_name` + `family_name` when the IdP sends no `name`; `FakeIdentityProvider` emits both claims.

### Dependencies

- PHP `^8.3`, Laravel 12 and 13 (`illuminate/support`, `illuminate/http`, `illuminate/cache`), `firebase/php-jwt` `^7.0`, `guzzlehttp/guzzle` `^7.8 || ^8.0` (Guzzle 8 allowed since #10; Laravel 13 accepts it, Laravel 12 stays on Guzzle 7).

[Unreleased]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.14...HEAD
[1.0.0-rc.14]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.13...v1.0.0-rc.14
[1.0.0-rc.13]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.12...v1.0.0-rc.13
[1.0.0-rc.12]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.11...v1.0.0-rc.12
[1.0.0-rc.11]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.10...v1.0.0-rc.11
[1.0.0-rc.10]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.9...v1.0.0-rc.10
[1.0.0-rc.9]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.8...v1.0.0-rc.9
[1.0.0-rc.8]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.7...v1.0.0-rc.8
[1.0.0-rc.7]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.6...v1.0.0-rc.7
[1.0.0-rc.6]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.5...v1.0.0-rc.6
[1.0.0-rc.5]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.4...v1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.3...v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.9...v1.0.0-rc.1
[1.0.0-beta.9]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.8...v1.0.0-beta.9
[1.0.0-beta.8]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.7...v1.0.0-beta.8
[1.0.0-beta.7]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.6...v1.0.0-beta.7
[1.0.0-beta.6]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.5...v1.0.0-beta.6
[1.0.0-beta.5]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.4...v1.0.0-beta.5
[1.0.0-beta.4]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.3...v1.0.0-beta.4
[1.0.0-beta.3]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.2...v1.0.0-beta.3
[1.0.0-beta.2]: https://github.com/qiick-io/laravel-oidc/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/qiick-io/laravel-oidc/releases/tag/v1.0.0-beta.1

# Public API and deprecation policy

This is the public API of `qiick/laravel-oidc` that `1.0.0` freezes. Everything listed here follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and the deprecation policy below. A class marked `@internal` can change or disappear in any release. `tests/Arch/PublicApiTest.php` checks the class inventory, SSO session inspection and promotion signatures, the fake IdP's DNS option, config keys, environment variables and named routes.

## Classes

An app may use these classes as described in the README. "Construct" means the app builds instances itself; the constructor signature is then public too.

| Class | Public as |
| --- | --- |
| `Laravel\OidcServiceProvider` | the auto-discovered service provider |
| `Contracts\BreakGlassPolicyContract` | implemented by the app (an app binds its own) |
| `Contracts\ProviderConfigurationRepositoryContract` | implemented by the app (an app binds its own) |
| `Contracts\RoleSynchronizationContract` | implemented by the app (an app binds its own) |
| `Contracts\SecondFactorChallengeContract` | implemented by the app (an app binds its own) |
| `Contracts\SsoSettingsContract` | implemented by the app (an app binds its own audited settings) |
| `Contracts\UserClaimSynchronizationContract` | implemented by the app (an app binds its own) |
| `Contracts\UserProvisioningContract` | implemented by the app (an app binds its own) |
| `Repositories\ConfigProviderConfigurationRepository` | default repository; an app may wrap it |
| `Repositories\ConfigSsoSettingsRepository` | default SSO settings (the config defaults); an app may wrap it |
| `Services\AuthorizationCodeFlowService` | `redirect()`, `handleCallback()`, `assertProviderIsUsable()` |
| `Services\OidcLoginService` | `login()` |
| `Services\RpInitiatedLogoutService` | `endSessionUrl()` |
| `Services\SsoOnlyModeService` | `isActive()`, `loginOptions()`, `canUseLocalLogin()` |
| `Services\StepUpAuthenticationService` | resolved from the container; `authorizationUrl()`, `authenticate()`, `isSsoSession()`, `hasPendingSsoSession()`, `hasSsoSessionState()`, `ssoSessionIdentity()` |
| `Services\SsoLoginAuthorizationService` | in an app's own challenge, call `recordSecondFactor()` right before the `Auth::login()` that ends it. Use `hasPromotedPendingSsoIdentity()` after the login to observe promotion |
| `Services\UserLinkingService` | `resolve()`; apps construct it with named arguments |
| `Services\EloquentUserProvisioningService` | default `UserProvisioningContract` |
| `Services\FortifySecondFactorChallengeService` | default `SecondFactorChallengeContract`; apps construct it |
| `Services\RoleBreakGlassPolicyService` | default `BreakGlassPolicyContract` |
| `Services\SpatieRoleSynchronizationService` | default `RoleSynchronizationContract` |
| `Services\NullUserClaimSynchronizationService` | default `UserClaimSynchronizationContract` |
| `Data\AuthenticatedIdentityData` | read by apps (claims, `claim()`, `authTime()`, `acr()`, `amr()`, `personName()`, `idToken()`, `accessToken()`). Tokens are for in-request use. JSON and native PHP debug output contain selected metadata. PHP serialization is refused. |
| `Data\ProviderConfigurationData` | apps construct it in their own repository; read the secret with `clientSecret()` and ask `isPublicClient()`. The `$clientSecret` property was removed in `1.0.0`. Debug output, exports, casts and stack trace frames that receive the object do not contain the secret. `serialize()` and `unserialize()` throw `LogicException`. |
| `Data\PersonNameData` | returned by `AuthenticatedIdentityData::personName()`; `fullName()` |
| `Data\LoginOptionsData` | returned by `SsoOnlyModeService::loginOptions()` |
| `Data\SsoSessionIdentityData` | returned by `StepUpAuthenticationService::ssoSessionIdentity()`; readonly `issuer`, `subject`, `authenticatedAt`, `authTime` |
| `Enums\LoginRefusalReasonEnum` | cases and `message()` |
| `Enums\TokenEndpointAuthMethodEnum` | cases |
| `Erasure\OidcEraser` | resolved from the container; `erase()`, `DELETE`, `ANONYMISE` |
| `Erasure\ErasureReport` | read by apps; `changed()`, `toArray()` |
| `Erasure\OrganisationScopeUnsupportedException` | caught when an app requests organisation-scoped OIDC erasure or export |
| `Export\OidcExporter` | resolved from the container; `export()` (GDPR Art. 15 / 20, fleet rule F37), returning the shape below |
| `Events\SubjectErasedEvent` | listened to by apps; carries the erasure report |
| `Events\OidcIdentityLinkedEvent`, `Events\OidcLoginSucceededEvent`, `Events\OidcUserProvisionedEvent`, `Events\OidcLogoutReceivedEvent` | listened to by apps |
| `Exceptions\OidcException`, `Exceptions\IdentityProviderRequestException`, `Exceptions\InvalidCallbackException`, `Exceptions\InvalidTokenException`, `Exceptions\LoginRefusedException`, `Exceptions\OidcNotConfiguredException` | caught by apps |
| `Models\UserIdentity`, `Models\OidcLogoutRevocation` | queried by apps; their tables are listed below |
| `Http\Controllers\*Controller` | route targets an app may register itself (see `oidc.routes.except`) |
| `Http\Middleware\EnsureOidcSessionIsActiveMiddleware` | app middleware for session-authenticated routes outside `web`, after session startup and before authentication |
| `Console\Commands\*Command` | through their command names and options only |
| `Testing\FakeIdentityProvider` | the in-memory IdP for app tests |

Other public members of these classes are internal, even without an `@internal` tag, and can change in any release: `AuthorizationCodeFlowService::SESSION_KEY`, `PENDING_LOGIN_SECONDS` and `MAXIMUM_PENDING_LOGINS`; `RpInitiatedLogoutService::hasMatchingReturnState()`, `STATE_COOKIE` and `HOST_STATE_COOKIE`; `AuthenticatedIdentityData::idTokenAlgorithm()`; `PersonNameData::fromClaims()`; `ConfigProviderConfigurationRepository::DEFAULT_CALLBACK_PATH`; `UserIdentity::caseExactCollation()` and `userModel()`; `OidcLogoutRevocation::maximumConfiguredLifetimeSeconds()`, `sessionLifetimeMinutes()`, `maximumRetentionSeconds()`, `isSessionLifetimeCovered()` and the `corroboratingSessionsOf()` scope. `UserIdentity::DEFAULT_PROVIDER_KEY` is public (see the tables below).

Every class name above is in the `Qiick\Oidc` namespace.

What a minor release may add depends on who implements the class:

- **Contracts are implemented by the app.** Every `Contracts\*Contract` above is an interface an app may implement, so adding a method to it, or a parameter to one of its methods (even an optional one), breaks every implementation: that is a **major** change. A contract gains a capability only through a new, separate interface that an implementation may add (for example, the multi-provider registry, #137, will come as its own `ProviderRegistryContract`; `ProviderConfigurationRepositoryContract::configuration()` keeps its signature).
- **Classes the package implements** (services, data objects, events, exceptions, the eraser and the exporter) may gain a method, a class, or a trailing optional constructor parameter in a minor release. An app that extends a non-final one of them overrides at its own risk.
- **Enums** may gain cases in a minor release. Include a `default` arm when matching on a package enum.

## SSO session inspection

- `hasPendingSsoSession(Session $session): bool` reports whether an SSO attempt is parked for the app's second factor. A parked attempt may have expired. The package checks eligibility when the app completes the challenge.
- `hasSsoSessionState(Session $session): bool` reports either stored or parked SSO state. It stays true when an expired attempt finishes and leaves an unreadable marker. Withhold local-password assurance when it returns true. When it returns false, require the app's own successful password verification before granting that assurance.
- `ssoSessionIdentity(Session $session): ?SsoSessionIdentityData` returns the readable, completed SSO identity. It returns `null` for an unreadable or absent identity. Reading an older identity can update its stored session format. Read `authenticatedAt` for the recorded callback time and `authTime` for the validated provider authentication time, when available. Both are Unix timestamps in seconds. Use `authTime` in the app's freshness policy and match both `issuer` and `subject` to the linked account.
- After `Auth::login()`, call `SsoLoginAuthorizationService::hasPromotedPendingSsoIdentity(string $guard, Authenticatable $user): bool` with the login's guard and user. It reports whether the latest login on that guard in this request promoted a readable pending identity for that user, even when the previous and current public identity values are equal. An allowed local login outside SSO-only mode can also promote a pending identity. Apply your app's second-factor checks separately. Use `ssoSessionIdentity()` to read the promoted identity and its validated `authTime`.

## Testing OIDC integrations

- Post provider-issued logout tokens (including rejected cases) to the named `oidc.backchannel-logout` route. Use a token for the linked subject to arrange a logout record for export or erasure tests. To arrange a revoked SSO browser session, first complete login as that user through `oidc.redirect` and `oidc.callback`, then send the logout token from a separate request. [The in-memory IdP](../README.md#testing-your-app) supports both flows.
- Use `Testing\FakeIdentityProvider::fake()` for deterministic DNS and HTTP in browser login tests with `APP_ENV=testing`. It defaults to a fixed public address for the fake issuer's host. To control the DNS answers, pass a `Qiick\Outbound\Contracts\HostResolverContract` as the optional `hostResolver` argument. The resolver applies only to the IdP transport, which checks and pins the supplied answers using the same rules as in production.
- Exercise discovery through `oidc.redirect`, `StepUpAuthenticationService::authorizationUrl()` or `AuthorizationCodeFlowService::assertProviderIsUsable()`. Exercise token exchange through `oidc.callback` or `StepUpAuthenticationService::authenticate()`. The package tests verify [refusal when a later discovery request resolves to a private address](../tests/Feature/DiscoveryTest.php) and [DNS pinning within each HTTP request](../tests/Feature/RemoteUrlGuardPinTest.php).

## Configuration and environment

Use `oidc.http.allow_private_hosts` only in local development config. It defaults to `false`. Remove the old `OIDC_ALLOW_PRIVATE_HOSTS` environment variable before upgrading.

Config keys (all under `oidc.`): `enabled`, `issuer`, `client_id`, `client_secret`, `button_label`, `provision_users`, `auto_link`, `sso_only`, `redirect_uri`, `allowed_domains`, `require_verified_email`, `home`, `login_url`, `users.model`, `users.table`, `users.email_column`, `users.active_column`, `break_glass.roles`, `break_glass.require_two_factor`, `break_glass.query_parameter`, `roles.enabled`, `roles.claim`, `roles.organisation`, `roles.map`, `roles.forbidden`, `mfa.required`, `mfa.trust_provider`, `mfa.amr_values`, `mfa.acr_values`, `mfa.request_acr_values`, `mfa.max_age`, `mfa.require_requested_acr`, `post_logout_redirect_uri`, `logout.redirect_to`, `userinfo`, `routes.enabled`, `routes.prefix`, `routes.middleware`, `routes.except`, `backchannel_logout.schedule`, `backchannel_logout.rejected_requests_per_minute`, `backchannel_logout.revocation_ttl_seconds`, `backchannel_logout.max_retention_seconds`, `frontchannel_logout.enabled`, `scopes`, `token_endpoint_auth_method`, `id_token.algorithms`, `id_token.leeway_seconds`, `id_token.trusted_audiences`, `cache.store`, `cache.discovery_ttl_seconds`, `cache.jwks_ttl_seconds`, `cache.jwks_refetch_cooldown_seconds`, `migrations.load`, `http.timeout_seconds`, `http.connect_timeout_seconds`, `http.max_response_bytes`, `http.discovery_base`, `http.server_origin`, `http.allow_private_hosts`.

Environment variables: `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_BUTTON_LABEL`, `OIDC_HTTP_TIMEOUT`, `OIDC_HTTP_CONNECT_TIMEOUT`, `OIDC_MAX_RESPONSE_BYTES`, `OIDC_DISCOVERY_BASE`, `OIDC_SERVER_ORIGIN`, `OIDC_MIGRATIONS_LOAD`. The names renamed during the betas (`OIDC_JIT`, `OIDC_ONLY` and the config keys in UPGRADING.md) were removed before 1.0 and are not read; a published config that still sets a removed key, or an environment that still sets `OIDC_JIT` or `OIDC_ONLY` (any value), stops the boot with an error naming the current name. The SSO switches are `SsoSettingsContract` settings and read no environment variable: `OIDC_SSO_ONLY` and `OIDC_FRONTCHANNEL_LOGOUT` stop the boot the same way, because ignoring them would fail open, and `OIDC_ENABLED`, `OIDC_PROVISION_USERS` and `OIDC_AUTO_LINK` are ignored (off).

A key added in a minor release always has a default, and a config file published before it keeps working (the package reads it with a default).

## Routes, commands, events and tables

| Name | Method | Default URI |
| --- | --- | --- |
| `oidc.redirect` | `GET` | `/auth/oidc/redirect` |
| `oidc.callback` | `GET` | `/auth/oidc/callback` |
| `oidc.backchannel-logout` | `POST` | `/auth/oidc/backchannel-logout` |
| `oidc.frontchannel-logout` | `GET` | `/auth/oidc/frontchannel-logout` |
| `oidc.logged-out` | `GET` | `/auth/oidc/logged-out` |

`oidc.routes.prefix` changes the path prefix. `oidc.routes.except` excludes individual routes by name so an app can register its own handler. `oidc.routes.enabled` controls registration of all five routes. The front-channel endpoint returns `404` unless the feature is enabled.

- Commands: `oidc:check` (exit code), `oidc:configure` (`--issuer`, `--client-id`, `--client-secret`, `--write-env`, `--json`, and the JSON report keys), `oidc:import-legacy-subjects` (`--column`, `--issuer`, `--dry-run`), `oidc:prune-logout-revocations` (`--chunk`, `--dry-run`).
- Events: `OidcIdentityLinkedEvent`, `OidcLoginSucceededEvent` and `OidcUserProvisionedEvent` each carry the linked identity's `identityPublicId` UUID. `OidcLogoutReceivedEvent` carries `channel`, `issuer`, `subject` and the nullable, [versioned `sessionIdHash`](./stored-formats.md#logout-event-session-digest). `SubjectErasedEvent` carries the aggregate erasure report.
- Tables: `user_identities` and `oidc_logout_revocations`, as created by the package migrations. From the first 1.0 release candidate the migrations are forward-only and additive ([decision](./decisions/2026-11-30-migration-freeze-starts-at-1-0-rc.md)). The reference schema is the comment block and body of each `create_` migration; in short:
  - `user_identities`: `public_id` (UUID v7), `user_id` (NULL only on anonymised rows), `issuer`, `provider_key`, `subject`, the `*_at_link` snapshots, the `last_*` login metadata, `schema_version` (row format, starts at 1), `metadata` (JSON), `created_at`, `updated_at`. Unique keys: `public_id`, (`issuer`, `subject`) (one owner per subject: every lookup uses that pair) and (`user_id`, `issuer`, `provider_key`). `created_at` and `updated_at` are never NULL.
  - `oidc_logout_revocations`: `issuer`, `sid`, `sub`, `jti`, `replay_key`, `channel`, `received_at`, `expires_at`, `metadata`, `created_at`, `updated_at`. Unique keys: (`issuer`, `jti`) and (`issuer`, `replay_key`). `replay_key` formats are in [stored-formats.md](./stored-formats.md).
  - `provider_key` uses the same byte-exact collation as `issuer` and `subject`; MySQL needs 8.0.17 or newer for `utf8mb4_0900_bin`.
  - Every date column is `DATETIME` (MySQL `TIMESTAMP` ends in 2038). The package reads, writes and compares dates in UTC independently of `app.timezone`.
  - `user_identities.user_id` is a bigint foreign key to the host user table. `user_identities.last_id_token_alg` is nullable `TEXT`.
  - `issuer`, `subject`, `sid`, `sub` and `jti` compare byte for byte: on MySQL they use `utf8mb4_0900_bin`, on MariaDB `utf8mb4_nopad_bin` (binary, NO PAD, so neither case nor a trailing space folds two values into one); PostgreSQL and SQLite compare text that way already.
- Reserved identity columns: `user_identities.subject_type` defaults to `NULL`, and `user_identities.provider_key` is never `NULL`: package login and import write `'default'` (`UserIdentity::DEFAULT_PROVIDER_KEY`) until the [multi-provider registry work (L4)](./decisions/2026-11-22-defer-provider-registry.md) names further client registrations.
- Export shape: `OidcExporter::export(string $userId, string $userPublicId, array $publicIds = [], ?string $organisationId = null)` takes the eraser's subject keys and returns `{"user_identities": {"basis": "observed", "rows": [...]}, "oidc_logout_revocations": {"basis": "observed", "rows": [...]}}` (a store that mixes provided and observed data takes `observed`). A `user_identities` row has `public_id`, `issuer`, `provider_key`, `subject`, `subject_type`, `link_method`, `email_at_link`, `email_verified_at_link`, `preferred_username_at_link`, `name_at_link`, `last_login_at`, `last_auth_time_at`, `last_acr`, `last_amr`, `last_id_token_alg`, `metadata`, `created_at`, `updated_at`; a `oidc_logout_revocations` row has `issuer`, `channel`, `sub`, `sid`, `jti`, `received_at`, `expires_at`, `metadata`, `created_at`. Values are scalars or `null`: dates are RFC 3339 UTC (`2026-11-30T12:00:00Z`) and JSON columns are JSON strings. Internal ids (`id`, `user_id`) and the `replay_key` digest are left out. It reads the stores `OidcEraser` erases and writes nothing, but discloses less: an identity matched by `publicIds` only when it belongs to `userId` or to nobody, and a logout revocation only when its `sub` is one of the person's subjects (no subject-less, SID-only rows). The eraser's `cache:` and `cleartext:` report entries are counters, not exported stores. That is a recorded exception to the store-name parity of F37 ([decision](./decisions/2026-12-17-export-covers-table-stores.md)). An organisation scope throws `OrganisationScopeUnsupportedException`.
- Back-channel protocol errors and failed logouts (the IdP or the database is unavailable) use HTTP `400` with `error: invalid_request` and `error_description`. Over-budget rejections use HTTP `429` with `error: too_many_requests`, `Retry-After`, and `RateLimit-Policy: "oidc-backchannel-logout";q=<limit>;w=60` / `RateLimit: "oidc-backchannel-logout";a=0;w=<Retry-After>` (draft-ietf-httpapi-ratelimit-headers-12).
- Session keys (`oidc.identity`, `oidc.pending_identity`, `oidc.pending_logins`) and cache keys are internal. Cache keys carry a format version (`oidc:v1:…`), so a later release that changes a cached value's shape changes the segment instead of reading the old shape during a rolling deploy.

## Deprecation policy

- A **patch** release fixes bugs and security issues. It never removes or renames anything public, and changes behaviour only to fix a defect or close a security gap, with an upgrade note in the CHANGELOG.
- A **minor** release may add public API and may **deprecate** it: the item keeps working, gets a `@deprecated` tag naming its replacement and the version that deprecated it, and the CHANGELOG lists it under "Deprecated". A deprecated config key or env var keeps being read; where the replacement exists, the package reads both and the new one wins.
- Only a **major** release removes or renames public API, changes a public signature incompatibly, or changes a default in a way an app must react to. `UPGRADING.md` describes every such change.
- Security is the exception: if keeping a public behaviour would leave apps open to an attack, a minor or patch release may change it, with a "Security" entry in the CHANGELOG and an upgrade note.
- Before `1.0.0` (the betas), breaking changes may land in any release; each one is listed under "Upgrade notes" in the CHANGELOG and in `UPGRADING.md`.

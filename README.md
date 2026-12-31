<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-light.svg">
    <img alt="laravel-oidc: OpenID Connect client for Laravel" src=".github/assets/header-light.svg" width="100%">
  </picture>
</p>

# laravel-oidc

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/qiick-io/laravel-oidc/badge)](https://scorecard.dev/viewer/?uri=github.com/qiick-io/laravel-oidc)

PHPStan at `max` and the existing CI checks cover PHP. CodeQL covers GitHub Actions and JavaScript/TypeScript.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4?logo=php&logoColor=white)](./composer.json)
[![Laravel](https://img.shields.io/badge/Laravel-12%20%7C%2013-FF2D20?logo=laravel&logoColor=white)](./composer.json)
[![Packagist](https://img.shields.io/packagist/v/qiick/laravel-oidc?include_prereleases)](https://packagist.org/packages/qiick/laravel-oidc)

> **Status:** 1.0 release candidate. See the [upgrade notes](./UPGRADING.md) and [CHANGELOG.md](./CHANGELOG.md).

OpenID Connect client for Laravel: PKCE, id_token validation, logout, role mapping. Works with any IdP.

## What it is / who it is for / not for

**What it is.** An OpenID Connect *relying party* for Laravel: authorization-code + PKCE, `id_token` validation, RP-initiated and back-channel logout, and role mapping. It works with any standard identity provider (Keycloak, Zitadel, Authentik, Microsoft Entra ID, Google Workspace, Signaculum). It is the shared SSO login of the [qiick](https://qiick.io) apps.

**Who it is for.** Laravel 12–13 apps that want optional SSO without owning their own OIDC client.

**Who it is not for.** Not an identity provider or authorization server (that is Signaculum / `laravel-mcp-oauth` for MCP). Local login stays in the app. SSO is optional and stays off until it is configured.

## Requirements

- PHP 8.4 or later in the 8.x series (`^8.4` in `composer.json`)
- Laravel 12 or 13 (`illuminate/*` `^12.0 || ^13.0`)
- A host user table with a bigint `id` for the identity foreign key
- A server-side session driver (`database`, `redis`, `file`). The `cookie` driver does not work: the session holds the `id_token` for logout, browsers drop a cookie above about 4 KB, and the user is a guest again on the next request.
- `qiick/laravel-outbound` with the constraint in `composer.json`

CI runs Pest on every cell of PHP 8.4/8.5 × Laravel 12/13 × lowest/stable, plus end-to-end jobs against Keycloak 26, Signaculum and Zitadel.

## Installation

Install Laravel OIDC with Outbound. Listing both packages with the RC
stability flag permits Composer to select their release candidates in a
project that defaults to stable versions.

```bash
composer require 'qiick/laravel-oidc:^1.0@rc' 'qiick/laravel-outbound:^1.0@rc'
php artisan vendor:publish --tag=oidc-config
php artisan migrate   # user_identities, oidc_logout_revocations and the webhook_* tables of laravel-outbound
php artisan oidc:configure --issuer=https://idp.example.com/realms/acme --client-id=my-app --client-secret=...
```

`oidc:configure` checks the setup against the IdP without a browser:
- settings, discovery (exact issuer, code flow, PKCE `S256`), end-session support;
- the capabilities the IdP advertises: back-channel logout with `sid`, front-channel logout with `iss` and `sid` (when it is on), and the requested `acr` values against `acr_values_supported`. These are warnings only; `--json` lists them under `identity_provider_capabilities` (`frontchannel_logout_supported`, `frontchannel_logout_session_supported`, `backchannel_logout_supported`, `backchannel_logout_session_supported`, `acr_values_supported`, `claims_parameter_supported`) for a settings UI;
- signing algorithms and JWKS keys, client type, redirect URI;
- the configured app time zone (the OIDC tables use UTC);
- that `session.lifetime` is a whole number and `oidc.cache.store` names a defined store (`host settings`; without a store the discovery checks are skipped);
- that the session driver keeps sessions on the server (see [Requirements](#requirements));
- that every middleware group with a Laravel session, such as `api` with Sanctum's `statefulApi()`, also has the logout check (see [Back-channel logout](#back-channel-logout));
- that the cache store can make each login `state` single-use (a failure for the array driver outside tests);
- that IdP MFA allowlists have an explicit trust setting, and that required MFA has trusted claims or usable local Fortify enrollment when using the default challenge;
- when front-channel logout is on, that its route is registered;
- in SSO-only mode, that a break-glass account exists.

It prints the URIs to register at the IdP: the redirect URI, the post-logout redirect URI and the back-channel logout URI, plus the front-channel logout URI when front-channel logout is on. `--json` prints a machine-readable report for agents. `--write-env` writes `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` to `.env`, only when every check passed; turn SSO on in the app's settings. A secret passed as `--client-secret` shows in the shell history and the process list: on a shared host set `OIDC_CLIENT_SECRET` in the environment and leave the option out. `--write-env` creates a missing `.env` with the default file mode, so check its permissions. The command checks the setup as if SSO were on, without changing the setting. The exit code is `0` without failures. The client secret is never printed.

Run `php artisan oidc:check` in the deploy pipeline to validate the active setup without writing `.env` or using option overrides. It exits non-zero on a failed check. A custom second-factor adapter must be verified with a login to exercise its own enrollment rules.

In an application with Laravel Boost, run `php artisan boost:install` and select the package when prompted to install its [guidelines](resources/boost/guidelines/core.blade.php) and [skill](resources/boost/skills/qiick-oidc-configure-provider/SKILL.md).

## Configuration

The environment variables below configure the provider. The [public API inventory](./docs/public-api.md#configuration-and-environment) lists all keys and environment variables. An app can also supply provider settings from its own repository.

| Env var | Config key | Default | Meaning |
| --- | --- | --- | --- |
| `OIDC_ISSUER` | `oidc.issuer` | `null` | Issuer identifier, exactly as in the IdP's discovery document. |
| `OIDC_CLIENT_ID` | `oidc.client_id` | `null` | Client id registered at the IdP. |
| `OIDC_CLIENT_SECRET` | `oidc.client_secret` | `null` | Client secret; `null` for a public client (PKCE only). |
| `OIDC_BUTTON_LABEL` | `oidc.button_label` | `null` | Text of the SSO button on the login page. |

### SSO switches: application settings, not environment variables

An administrator turns these on in the app, so each change can be permission-checked and audited. Bind `Qiick\Oidc\Contracts\SsoSettingsContract` in a service provider's `register()` to the app's settings. The package resolves it whenever it builds a login or logout service, so a change applies to the next request. Throw when the store cannot be read, never answer `false`: the package then keeps SSO-only mode enforced (only break-glass accounts sign in locally) and still delivers back-channel and RP-initiated logouts, while SSO login, provisioning, auto-link and front-channel logout stay unavailable until the store answers. Unbound, the default `ConfigSsoSettingsRepository` reads the config keys below, which read no environment variable.

| Contract method | Config default | Meaning |
| --- | --- | --- |
| `isEnabled()` | `oidc.enabled` = `false` | Turns the SSO login on (the issuer and client id must be set too). |
| `isUserProvisioningEnabled()` | `oidc.provision_users` = `false` | Create a local user on the first SSO login. |
| `isAutoLinkEnabled()` | `oidc.auto_link` = `false` | Link to an existing local user with the same email, verified at the IdP and in the app. **Off by default** (Decision Luca, 2026-11-13); turn on only for a trusted IdP. |
| `isSsoOnlyEnabled()` | `oidc.sso_only` = `false` | SSO-only mode: hide the password form; a break-glass local admin still works. |
| `isFrontChannelLogoutEnabled()` | `oidc.frontchannel_logout.enabled` = `false` | The front-channel logout endpoint, see below. |

### Security-relevant defaults (decided in v1.0.0-beta.1, unchanged since)

| Topic | Default | Notes |
| --- | --- | --- |
| Auto-link (`oidc.auto_link`) | **off** | Opt in per provider. Existing Externa/Excubia installs that always auto-linked must turn auto-link on in their settings UI after migration if they still need email linking. |
| Verified email (`oidc.require_verified_email`) | **on** | Auto-link and JIT need `email_verified: true`. Per-provider opt-out for IdPs that never send the claim (Entra ID). |
| Remember-me for SSO | **never** | The IdP cannot end a session that a remember cookie restored, and a logout token without `sub` leaves the cookie valid. |
| 2FA after SSO | The app's challenge runs when required. Trust in IdP MFA is off by default. | Opt in with `oidc.mfa.trust_provider` and configure the accepted claims for the chosen IdP. |

### Timestamps are UTC

The package reads, writes and compares dates in `user_identities` and `oidc_logout_revocations` in UTC, regardless of `app.timezone`. Package columns use `dateTime` so they can hold dates past the MySQL `TIMESTAMP` limit of 2038. Exports render these dates in RFC 3339 UTC. For beta data written in another time zone, follow the [upgrade instructions](./UPGRADING.md#upgrading-from-a-beta).

Use UTC bounds in app queries against these columns, for example `UserIdentity::where('last_login_at', '>', now('UTC'))`.

## Protocol profile

What the package implements, from the accepted Signaculum SSO design (2026-11-05):

- **Flow:** authorization code with PKCE `S256` only, also for confidential clients. `state` and `nonce` on every login; each `state` is single-use, consumed with an atomic add on `oidc.cache.store`, so two parallel callbacks on one session cannot both pass (a cache that does not answer refuses the login). No implicit flow, no password grant.
- **`id_token`:** signed `RS256` by default; `RS384`, `RS512`, `ES256`, `ES384` and `PS256` can be enabled in `oidc.id_token.algorithms`. Validated on every login: signature through the JWKS (cached, refetched on an unknown `kid`; RSA keys of at least 2048 bits, EC keys only on the curve of their algorithm, `key_ops` honoured, a `kid` published twice refused; PS256 with a salt as long as the hash), no `crit` header, `iss`, `aud` (a string or a list of strings), `exp`, `iat`, `nonce`, `azp` when present, and `at_hash` against the access token when present (OIDC Core 3.1.3.8). Against cross-JWT confusion (RFC 8725 §3.11), a token typed `at+jwt` or `logout+jwt`, or carrying the back-channel logout event, is refused; no `typ` or `typ: JWT` is accepted, because OIDC Core defines none for the `id_token`; a `typ` that is present but not a string (JSON `null` included) is refused.
- **Session:** after the callback the app keeps its own Laravel session, regenerated. The session remembers the issuer, `sub`, `sid`, `acr`, `amr`, `auth_time` and the `id_token` (for logout) in a versioned payload; an unknown version ends the session. The `id_token` is stored encrypted with the app key (`Crypt`), so a database session row never holds the raw JWT (a session written by beta.6 is re-encrypted on its first read); the payload names its cipher, and a stored token that does not decrypt (a rotated `APP_KEY` without `APP_PREVIOUS_KEYS`, a changed `app.cipher`, tampering) ends the session. Every stored digest and ciphertext names its algorithm and version: see [docs/stored-formats.md](./docs/stored-formats.md). Access and refresh tokens are not stored.
- **Logout:** RP-initiated logout (`end_session_endpoint`, `id_token_hint`, `post_logout_redirect_uri`), back-channel logout (signed `logout_token`, matched by `sid` / `sub`) and, behind `oidc.frontchannel_logout.enabled` (off by default), front-channel logout (`iss` + `sid` in an IdP iframe). Revocations are stored durably in `oidc_logout_revocations`.
- **Claims:** `sub`, `email`, `email_verified`, `name`, `given_name`, `family_name`, `preferred_username`, `picture`, `locale`, `amr` / `acr`. Provider-specific claims, such as an `orgs` claim for roles, are read through config, never hard-coded.
- **Identity key:** the pair (`issuer`, `sub`), stored in a `user_identities` table and compared byte for byte on every database (binary collation on MySQL and MariaDB). A `sub` with leading or trailing whitespace is refused.

## Usage

```bash
php artisan migrate   # creates user_identities and oidc_logout_revocations
```

The package loads its migrations itself. An app that wants them in its own `database/migrations` publishes them (`php artisan vendor:publish --tag=oidc-migrations`) and sets `oidc.migrations.load` (`OIDC_MIGRATIONS_LOAD`) to `false`. The copies keep the package's file names, so you can publish them before or after the first `migrate`.

Up to `1.0.0-rc.5` the copies got the date of the day you published them. If those dated copies have run, keep them and do not publish again. If `migrate:status` shows them as pending because the package migrations ran first, delete them and publish again.

`qiick/laravel-outbound`, which this package requires, adds five `webhook_*` tables to `migrate` and the command `outbound:prune-deliveries` to the schedule. OIDC does not use them.

The package registers these routes under `oidc.routes.prefix` (`auth/oidc`). An app that registers one of them itself lists its name in `oidc.routes.except` and still gets the others; `oidc.routes.enabled = false` turns all of them off.

| Route | Name | Middleware | Purpose |
| --- | --- | --- | --- |
| `GET /auth/oidc/redirect` | `oidc.redirect` | `web`, `guest` | The SSO button: sends the browser to the IdP. |
| `GET /auth/oidc/callback` | `oidc.callback` | `web`, `guest` | The redirect URI to register at the IdP. |
| `POST /auth/oidc/backchannel-logout` | `oidc.backchannel-logout` | none | The back-channel logout URI to register at the IdP. The endpoint limits rejected requests per sender IP. |
| `GET /auth/oidc/frontchannel-logout` | `oidc.frontchannel-logout` | `throttle:60,1,oidc-frontchannel-logout:` | The front-channel logout URI; answers 404 unless `oidc.frontchannel_logout.enabled`. |

Point your SSO button at `route('oidc.redirect')`. The callback validates everything (see the protocol profile), finds or creates the local user, logs them in on the default guard, regenerates the session and redirects to `redirect()->intended(config('oidc.home'))`. On failure it redirects to `oidc.login_url` with a message under the `email` key: a refusal says why (inactive user, no linked account, ...), and a protocol or IdP failure shows a generic message and logs the technical one.

### Linking SSO identities to local users

The identity key is (`issuer`, `sub`), stored in `user_identities`. On each login:

1. If (issuer, sub) is already linked, that user signs in. The email does not matter.
2. Otherwise, with auto-link on, the local user with the same **verified** email is linked, unless that user is already linked to another identity of this issuer. The local address must be verified too: `hasVerifiedEmail()` for a model that implements `MustVerifyEmail`, otherwise a filled `email_verified_at`. A model with neither is never linked. Fill `email_verified_at` only after the person proved that they own the address, not at registration: someone else could register it first, keep the password and share the account. Turn auto-link on only for an IdP where users cannot choose an arbitrary email.
3. Otherwise, with provisioning on, a new user is created if the email domain is in `oidc.allowed_domains` (empty allows all). An existing account with that email is never duplicated.
4. Otherwise the login is refused.

An address with an internationalised domain is stored with the domain in its ASCII form: `anna@müller.example` becomes `anna@xn--mller-kva.example`. An existing local account matches in either spelling, and so does `oidc.allowed_domains`. The part before the `@` must be ASCII.

Users with `false` in `oidc.users.active_column` (for example `is_active`) are always refused. The default JIT provisioning fills `name` (the `name` claim, else `given_name` + `family_name`), `email`, an unusable random password and `email_verified_at`. It leaves `email_verified_at` empty only when the IdP sends `email_verified: false`. With `oidc.require_verified_email` off, an IdP that sends no `email_verified` claim therefore creates an account with a verified address. Apps with `first_name` / `last_name` columns use `$identity->personName()`: it returns `given_name` / `family_name`, or `name` split with the last word as the family name. Apps with other columns or a default role bind their own provisioning:

```php
$this->app->bind(UserProvisioningContract::class, ProvisionSsoUserService::class);
```

`OidcIdentityLinkedEvent`, `OidcUserProvisionedEvent` and `OidcLoginSucceededEvent` each carry one UUID, `identityPublicId`. Synchronous or queued listeners can look up `UserIdentity` by `public_id` and load its `user` relation as needed. A queued listener should handle a missing link, since it can be erased before the job runs. Use `UserClaimSynchronizationContract` for request-time access to the claims.

### Role mapping

Off by default (`oidc.roles.enabled`). At every SSO login, before the user is signed in, the IdP's roles are mapped to app roles:

```php
'roles' => [
    'enabled' => true,
    'claim' => 'orgs',            // Signaculum with the qiick.orgs scope
    'organisation' => '0193a5b2-7c3e-7d4f-9a1b-2c3d4e5f6a7b', // immutable organisation ID
    'map' => ['owner' => 'admin', 'admin' => 'admin', 'member' => 'editor'],
    'forbidden' => [],
],
```

- Only the app roles that appear as values of `map` are ever granted or revoked. Every other local role is left alone.
- `super-admin`, the `forbidden` roles and the `oidc.break_glass.roles` are never granted, even when mapped, and never revoked, so the break-glass admin stays local and the IdP cannot open SSO-only mode.
- The organisation ID must exactly match a membership's `id` after converting integer claim IDs to strings. A user missing from the configured organisation loses the mapped roles. Without a readable claim in the login, the assigned roles stay as they are and one warning is logged. If your IdP leaves the claim out for a user who has no roles, it cannot take away the last role: remove that role in the app.
- For an IdP with a flat role or group list, set `claim` to its path (Keycloak `realm_access.roles`, Entra ID `roles`) and leave `organisation` null. Zitadel's `urn:zitadel:iam:org:project:roles` map (role name → org ids) is also accepted: the map keys are the role names. When Zitadel asserts project roles it also puts the project id in the id_token `aud`; add that project id to `oidc.id_token.trusted_audiences`.

The default `RoleSynchronizationContract` calls spatie/laravel-permission's `hasRole` / `assignRole` / `removeRole`. A mapped role missing in the app is skipped with a warning. Apps using Spatie teams must establish the correct team context before role synchronization or bind their own `RoleSynchronizationContract` to scope role changes.

### Second factor (MFA)

The app's second factor runs whenever its policy requires one. The default `SecondFactorChallengeContract` also requires it for a user who enabled Fortify TOTP voluntarily, even when `oidc.mfa.required` is `false`. Fortify starts the challenge through `two-factor.login` with `login.id` and `login.remember`. The successful challenge calls `Auth::login()` to complete the SSO session.

After the login, apps can call `SsoLoginAuthorizationService::hasPromotedPendingSsoIdentity($guard, $user)` to see whether it promoted a readable pending identity in this request. An allowed local login outside SSO-only mode can also promote a pending identity. Apply your app's second-factor checks separately. See [SSO session inspection](docs/public-api.md#sso-session-inspection).

OIDC accepts IdP MFA only when the app opts in with `oidc.mfa.trust_provider = true` and the signed ID token contains a configured `mfa.amr_values` entry (RFC 8176) or an `mfa.acr_values` entry. Both lists are empty by default. Choose the values for the configured provider. Only signed claims count. Set `oidc.mfa.max_age` if the app requires recent authentication before it accepts IdP MFA.

When the required challenge cannot start, such as when the user has yet to enroll or the challenge route is unavailable, OIDC refuses the login and logs the reason. Apps using passkeys, custom TOTP or another second-factor policy must bind their own implementation:

```php
$this->app->bind(SecondFactorChallengeContract::class, SsoSecondFactorChallengeService::class);
```

`oidc.mfa.request_acr_values` asks the IdP for a stronger login (`acr_values` on the authorization request). An app can also ask per login, through `AuthorizationCodeFlowService::redirect($request, ['acr_values' => '...'])` or the `claims` parameter (`{"id_token":{"acr":{"essential":true,"values":[...]}}}`). Each pending login remembers what it asked for, and the callback checks the answer:

- `acr` is optional and `acr_values` only a request (OIDC Core 2 and 3.1.2.1), so by default a missing `acr`, or one that is not among the requested values, does not refuse the login: it counts as "MFA not proven", whatever `amr` says, and the app's own second factor runs.
- With `oidc.mfa.require_requested_acr = true`, such a login is refused instead, for apps without their own second factor.
- In the `claims` parameter, `"essential": true` without `values` accepts any `acr` except `"0"` (OIDC Core 2: level 1 not met) but requires one; a voluntary request without values asks for nothing; `values` that are not a non-empty list of strings make nothing acceptable.

`oidc.mfa.max_age` (seconds, null by default) is sent as `max_age` to ask for a recent login; a `max_age` passed to `redirect()` wins over it and must be a whole number of seconds, 0 or more (anything else throws `InvalidArgumentException`). When it is sent, the `id_token` must carry `auth_time` (fractions of a second are dropped), and a login with `now - auth_time > max_age + oidc.id_token.leeway_seconds`, or an `auth_time` more than the leeway in the future, is refused (OIDC Core 3.1.2.1 and 3.1.3.7 step 13). Without `max_age`, `auth_time` is optional. An app with its own settings repository passes `maxAge` to `ProviderConfigurationData`.

### SSO-only mode and break-glass

With SSO-only mode on (`isSsoOnlyEnabled()`) the login page shows only the SSO button, and local logins are refused except for break-glass accounts. A break-glass account has one of `oidc.break_glass.roles` (default `super-admin`) and a confirmed second factor (`oidc.break_glass.require_two_factor`). A broken IdP therefore never locks out the owner. The mode is active only while SSO itself is configured, so turning SSO off restores local login for everyone.

- The login page reads `app(SsoOnlyModeService::class)->loginOptions($request)->toArray()`: `isSsoAvailable`, `isSsoOnly`, `isPasswordLoginVisible`, `buttonLabel`, `redirectUrl`. The password form is shown again with `?local=1` (`oidc.break_glass.query_parameter`). Hiding it is only cosmetic; the server enforces the rule.
- The package enforces the mode on every session-guard login (the `Login` event), whatever started it: `Auth::attempt()`, `Fortify::authenticateUsing()`, Fortify's two-factor challenge, `Passkeys::authorizeLoginUsing()`, `Auth::login()` or a remember-me cookie. No app wiring is needed, and an app callback cannot bypass it. A login passes only in three cases:
  - it is the package's own callback login;
  - it completes a parked SSO login on the same guard for the same user, with request-local proof that the app's second factor passed;
  - the user is a break-glass account.

  Anything else is rolled back for the refused user only (session key, remember cookie and remember token) and refused with a validation error on `email` that has the message of a wrong password (`auth.failed`). An error while deciding, such as a failing break-glass policy, is rolled back the same way and then rethrown.
- Proof of the second factor: Fortify's two-factor challenge provides it through its `ValidTwoFactorAuthenticationCodeProvided` event, on the `fortify.guard` guard. An app with its own `SecondFactorChallengeContract` calls `app(SsoLoginAuthorizationService::class)->recordSecondFactor($guard, $user)` right before the `Auth::login()` that ends its challenge; without it, that challenge's logins are refused in SSO-only mode. A parked identity alone authorizes nothing.
- Not covered, because these paths fire no `Login` event: `Auth::onceUsingId()`, `Auth::setUser()` / `actingAs()`, and stateless token or request guards. They are the app's to restrict. Sessions established before the mode was switched on stay signed in until they end. The listeners are global, so console commands and jobs that call `Auth::login()` are refused too.
- Password checks through `Auth::attempt()`, `Auth::validate()` and Fortify's default password check are refused earlier: a correct password fails like a wrong one, with the same message, `Failed` event, rate limit and time. A refused user never reaches the two-factor challenge, and nobody learns that a password is right. Say on the login page that SSO is required, not in the error.
- In a callback that checks the password itself, such as `Fortify::authenticateUsing()`, return null when `app(SsoOnlyModeService::class)->canUseLocalLogin($user)` is false, inside the same time box as a wrong password. Without it the login is still refused, but later, and an attacker can tell the two cases apart.
- The package registers its own `eloquent` user provider for this, a subclass of Laravel's. With an app's own user provider, `Auth::validate()` throws a `ValidationException` for a correct password of a refused user; answer it as you answer `false`. A signed-in user can still confirm the current password with the `current_password` rule or the provider's `validateCredentials()`. Fortify's password confirmation calls `Auth::validate()`, which counts as a sign-in, so it refuses these users. Let them [confirm through SSO](#step-up-through-sso), or check the password yourself in `Fortify::confirmPasswordsUsing()` with `validateCredentials()`.
- A remember-me cookie of a user who is not a break-glass account no longer restores a session in SSO-only mode; the user signs in through SSO again.

An app with another notion of owner binds `BreakGlassPolicyContract`.

### Using the protocol layer directly

An app with its own routes can call the services:

```php
$identity = app(AuthorizationCodeFlowService::class)->handleCallback($request); // throws an OidcException subclass
$challenge = app(OidcLoginService::class)->login($request, $identity);          // null when signed in, else the 2FA challenge; throws LoginRefusedException
```

`$identity->claims` holds the validated `id_token` claims plus the userinfo claims (`oidc.userinfo`, on by default). The userinfo `sub` must match the `id_token`, and the signed `id_token` wins any conflict.

### Step-up through SSO

A step-up asks a signed-in user to authenticate again at the IdP before a sensitive action. `StepUpAuthenticationService` is for a component that creates and stores its own `state`, nonce and PKCE verifier, such as `qiick/laravel-access`:

```php
use Qiick\Oidc\Services\StepUpAuthenticationService;

$stepUp = app(StepUpAuthenticationService::class);

// Start: `state`, `nonce`, `code_challenge` and `code_challenge_method` (S256) are required.
$url = $stepUp->authorizationUrl($issuer, [
    'state' => $state,
    'nonce' => $nonce,
    'code_challenge' => $codeChallenge,
    'code_challenge_method' => 'S256',
    'prompt' => 'login',
    'max_age' => 0,
]);

// On the redirect URI, after you matched `state` with this browser and used it up:
// $expectedSubject is `user_identities.subject` of the signed-in user at this issuer, never a value from the request.
$identity = $stepUp->authenticate($request, $issuer, $expectedSubject, $code, $codeVerifier, $nonce); // throws an OidcException subclass
```

The IdP returns to `oidc.redirect_uri`, the same URI as for a login. The package checks the response `iss`, exchanges the code with the configured client authentication, validates the `id_token`, refuses another `sub` than the expected one and adds the userinfo claims (`oidc.userinfo`). It signs nobody in and writes nothing. **Your app must check the rest before it accepts the action:**

- `authTime()` is not null and recent. `max_age` only asks the IdP for a fresh login, and `authenticate()` does not know what you asked for;
- `amr()` or `acr()` proves the strength you need. They hold what the IdP returned, not what you asked for: an IdP may ignore `acr_values`. The three values come from the signed `id_token` only.

Use these methods on the current session:

- `hasPendingSsoSession($session)` reports SSO state parked for the app's second factor.
- `isSsoSession($session)` reports a readable, completed SSO identity. `ssoSessionIdentity($session)` returns that identity's issuer, subject and authentication timestamps.
- `hasSsoSessionState($session)` also detects parked state and unreadable completed state. Withhold local-password assurance when it returns true. When it returns false, require the app's own successful password verification before granting that assurance.

See [SSO session inspection](docs/public-api.md#sso-session-inspection) for the return types and timestamp details.

A settings page can check a new issuer before it stores it: `app(AuthorizationCodeFlowService::class)->assertProviderIsUsable($configuration)` drops the cached discovery document, fetches it again and throws an `OidcException` when the IdP does not answer or cannot be used.

### Logout

RP-initiated logout also asks the IdP to end its session. Resolve the URL before clearing the local session so the service can read the stored `id_token`. If discovery fails or the provider settings cannot be read, `endSessionUrl()` returns `null` and the app still signs the user out locally.

```php
use Qiick\Oidc\Services\RpInitiatedLogoutService;

$endSessionUrl = app(RpInitiatedLogoutService::class)->endSessionUrl($request->session());

Auth::logout();
$request->session()->invalidate();
$request->session()->regenerateToken();

return $endSessionUrl !== null ? redirect()->away($endSessionUrl) : redirect('/');
```

By default the IdP sends the browser back to the package route `GET /auth/oidc/logged-out` (`oidc.logged-out`), which `oidc:configure` prints: register it at the IdP as a post-logout redirect URI. `endSessionUrl()` adds a random `state` (RP-Initiated Logout 1.0 §2) and keeps it for ten minutes in an HttpOnly, SameSite=Lax cookie without a `Domain` (even with `session.domain` set), because the app invalidates its session before the browser comes back. Over https the cookie is `__Host-oidc_logout_state`, Secure, on `/` (ASVS 5.0 3.3.3); over plain http it is `oidc_logout_state` on the route directory (`/auth/oidc`). The route checks the state, forgets the cookie and redirects to `oidc.logout.redirect_to` (default `/`), which comes from config only. A missing or wrong state is logged as a warning and still redirects: the local logout has already happened. An explicit `oidc.post_logout_redirect_uri` (or an app repository that passes its own `postLogoutRedirectUri`) other than the package route skips the state check; one equal to the route keeps it. The route is rate limited (60 requests a minute), since every unmatched state is logged.

### Back-channel logout

The package registers `POST /auth/oidc/backchannel-logout` (route `oidc.backchannel-logout`, no session, no CSRF). Register its absolute URL at the IdP as the back-channel logout URI. The endpoint checks the signature, `iss`, `aud`, `exp`, `iat`, the logout event as a JSON object, the absence of `nonce`, at least one of `sub` or `sid`, and `jti` (OIDC Back-Channel Logout 1.0 §2.6). An IdP can omit `typ` or send `logout+jwt` or `application/logout+jwt`, compared case-insensitively (§§2.4 and 4.1). Any other supplied type, including `JWT` and `at+jwt`, returns HTTP 400. Check the IdP before deploying. [Upgrade notes](./UPGRADING.md#logout-token-type)

The endpoint records the logout in `oidc_logout_revocations` and answers `200` after the row is committed. The unique `(issuer, jti)` key makes every `jti` single-use. `EnsureOidcSessionIsActiveMiddleware`, run in the `web` group right after the session starts, ends the matching local sessions on their next request:

- With `sid`, logout ends sessions with that issuer and SID. When the logout also has `sub`, it ends sessions without a SID for that issuer and subject if they were authenticated at or before the logout.
- With `sub` alone, logout ends every session for that issuer and subject authenticated at or before the logout.

**Turning SSO off signs out every SSO user on their next request**, including the administrator who turned it off if they signed in through SSO. The endpoint answers `404` while SSO is off, so the IdP could no longer end those sessions. Local sessions stay. Settings that cannot be read are not a decision to turn SSO off and sign nobody out.

Add `Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware` to every other middleware group that authenticates using the Laravel session. Place it directly after `StartSession`, as the package does in `web`. Laravel's priority list also moves it ahead of `auth` and of every other middleware on that list. It cannot move it ahead of your own unlisted middleware, so one that stands before the check in the group still sees the user of an ended session. For a Sanctum SPA with `$middleware->statefulApi()` in `bootstrap/app.php`, add `$middleware->api(append: [EnsureOidcSessionIsActiveMiddleware::class])` in the same middleware configuration callback.

Send the token as the form parameter `logout_token` in the request body. A token in the query string is refused, because it would end up in access logs.

The endpoint answers `400` when the request is invalid or the logout failed (§2.8). That includes a logout it cannot check because the IdP's discovery or keys cannot be read, and one it cannot store because the database is unreachable. The package first tries a locked database again for about three seconds. A failed logout stores nothing, so the IdP can send the same token again; whether it does is up to the IdP. The log names the cause.

While the IdP does not answer, the package does not ask it for every request: after a failed read of discovery or the keys it waits 5 seconds, then 10, then 20, up to `oidc.cache.jwks_refetch_cooldown_seconds`. Logins and logouts that need the missing document fail at once during that time.

On SQLite, parallel logouts compete for one write lock. Set `'transaction_mode' => 'IMMEDIATE'`, `'busy_timeout' => 5000` and `'journal_mode' => 'WAL'` on the connection in `config/database.php`; Laravel's defaults make a transaction fail at once when another one writes.

Rejected requests count toward `oidc.backchannel_logout.rejected_requests_per_minute` (600 per minute per sender IP by default, `null` disables it). Further rejections from that IP return `429` with `Retry-After`, `RateLimit-Policy` and `RateLimit` (draft-ietf-httpapi-ratelimit-headers-12, policy `"oidc-backchannel-logout"`) and omit the diagnostic log message. Above that limit, discovery must already be cached. With a positive `oidc.cache.jwks_refetch_cooldown_seconds`, the shared JWKS cooldown still permits a refresh so that a valid logout can pass after the IdP rotates its keys. When the cooldown is disabled, an over-budget sender can use cached keys only.

The rejection counter uses Laravel's `$request->ip()`. Behind a reverse proxy, configure `TrustProxies` with the proxy addresses or ranges and forwarding headers you actually use. Trusting `*` is unsafe if clients can reach the app directly or influence the address their proxy reports. If a managed platform requires wildcard trust, restrict access to its trusted ingress and verify that it supplies the client IP safely. The provider-wide JWKS cooldown also bounds refreshes across different sender addresses. See [Laravel's trusted proxy setup](https://laravel.com/docs/13.x/requests#configuring-trusted-proxies).

**The table is the source of truth; the cache is only an accelerator.** A cache hit ends the session at once, but a cache miss is never read as "not revoked": only the table answers that, so `cache:clear`, eviction or a cache per server never loses a logout. If the table cannot be read, the session is treated as revoked (fail closed) and the error is logged.

An OIDC session request without a cache hit performs one or two indexed lookups in the revocation table.

A logout row, including one with only a session ID, stays active for at least the Laravel `session.lifetime` in effect when it is written. The row can live longer to satisfy `oidc.backchannel_logout.revocation_ttl_seconds` or to cover the logout token's expiry plus the greater of 120 seconds and the JWT clock leeway. The application chooses its database retention ceiling through `oidc.backchannel_logout.max_retention_seconds`. It defaults to 30 days. Increase it only to cover longer sessions or replay windows required by the application. With `oidc.enabled=true`, the package refuses to boot if `session.lifetime` exceeds the ceiling. The runtime session check also ends OIDC sessions if their configured lifetime exceeds the ceiling, including when a custom provider repository enables SSO. The logout endpoint refuses tokens whose replay window exceeds the ceiling. Each cache entry expires within 24 hours, and the database can still revoke a session after its cache entry expires.

The package schedules `oidc:prune-logout-revocations` hourly with `onOneServer()` and `withoutOverlapping()`. It also runs while SSO is off, so stored logouts never outlive their expiry. Run Laravel's scheduler and configure a shared scheduler cache if you run it on several servers. Set `oidc.backchannel_logout.schedule` to `false` if your app schedules the command itself. Run `php artisan oidc:prune-logout-revocations --dry-run` to see how many rows are eligible.

The model is also `MassPrunable`, so `model:prune` uses the same eligibility rules. A missed run only leaves extra rows.

Every stored logout, back-channel or front-channel, dispatches `OidcLogoutReceivedEvent` after its row is committed. It carries `channel` (`backchannel` or `frontchannel`), `issuer`, `subject` (null for front-channel) and `sessionIdHash` (`v1:sha256:<hex>` of `sid`, or null). Listen to it to write the logout into the app's activity log. A refused or replayed logout dispatches no event. A listener that throws is logged after the logout has been stored. Queue listeners that perform slow work.

### Front-channel logout

Off by default. Back-channel logout already ends server sessions; front-channel logout (OIDC Front-Channel Logout 1.0) is for an IdP that can only notify the browser. To turn it on:

1. Turn it on in the app's settings (`SsoSettingsContract::isFrontChannelLogoutEnabled()`).
2. Register `{APP_URL}/auth/oidc/frontchannel-logout` (printed by `oidc:configure`) at the IdP as the front-channel logout URI, with "front-channel logout session required" (`frontchannel_logout_session_required`), so the IdP appends `iss` and `sid`.
3. Let the response be framed by the IdP. The endpoint sends `Content-Security-Policy: frame-ancestors <issuer origin>` and `Cache-Control: no-store`, and sets laravel-http-basics' `http_basics.keep_response_csp` request attribute so its strict CSP profile keeps that policy; an app middleware that forces `X-Frame-Options: DENY` or `frame-ancestors 'none'` on every response must skip this route.

The endpoint needs both `iss` and `sid`, requires `iss` to equal the configured issuer exactly, and records the logout in the same table with `channel = frontchannel`, so the middleware ends the session as for back-channel logout. It uses no session cookie (a cross-site iframe does not send a `SameSite=lax` cookie) and is rate limited.

Repeated notices for the same issuer and SID return success while the revocation is active. A notice after expiry creates a fresh revocation even if pruning has yet to run. The unique `(issuer, replay_key)` index makes active notices idempotent across servers. The front-channel SID digest has its own namespace (`v2:sid:sha256:…`, next to `v2:jti:sha256:…`), so a signed back-channel token can still record a separate revocation.

### Erasing a user's OIDC data

Call the eraser from the product's erasure orchestrator after it has blocked sign-in and invalidated the user's sessions. Pass the local user key as a decimal string and the user public ID as a UUID. The examples assume a `public_id` UUID column on the app's user model. A stock Laravel user has none, so pass another UUID that the app keeps for the person, or a fresh `(string) Str::uuid()`: the package checks the format and does not match rows with it. The optional `publicIds` list can also match a package identity by its public UUID.

```php
use Qiick\Oidc\Erasure\OidcEraser;

$report = app(OidcEraser::class)->erase(
    userId: (string) $user->getKey(),
    userPublicId: $user->public_id,
    mode: OidcEraser::DELETE,
    dryRun: true,
);
```

Set `dryRun: false` to apply the preview. `DELETE` deletes the identity rows. `ANONYMISE` leaves unlinkable rows and clears their profile and sign-in history. The eraser keeps the app's user row and explicitly processes the identity links before any foreign-key cascade. Passing an organisation ID throws `OrganisationScopeUnsupportedException`, since an OIDC identity is shared across organisations.

Both modes remove the personal fields and cache entries of revocations identified by issuer and subject, including session-only rows when that issuer has a single corroborating subject for the session ID. Signed logout rows keep a token fingerprint until expiry to preserve replay protection. Rows with an uncorroborated or ambiguous session ID follow the same retention window as other logout records. The report counts unresolved session-only rows for the affected issuers and reports their unresolved SID cache entries as `cache_ttl`. Each cache entry expires within 24 hours. Raw app session data and logout events stored by app listeners remain under the product's erasure and retention policy.

The report uses the fleet's `security_log` reason for retained logout evidence. The configured logout retention ceiling applies to those entries.

Each real run dispatches `SubjectErasedEvent` after commit with an aggregate `ErasureReport`. Repeating a completed run yields `changed() === 0`.

### Exporting a user's OIDC data

For an access (GDPR Art. 15) or portability (Art. 20) request, the product's export orchestrator calls the exporter with the same subject keys as the eraser. It reads the rows the eraser would erase and writes nothing:

```php
use Qiick\Oidc\Export\OidcExporter;

$packageData = app(OidcExporter::class)->export(
    userId: (string) $user->getKey(),
    userPublicId: $user->public_id,
);
```

The result has one entry per table, `user_identities` and `oidc_logout_revocations`, both with basis `observed` (the identity row mixes what the IdP released with observed sign-in history, so it takes F37's conservative floor), each with a `rows` list of JSON-encodable values; `docs/public-api.md` lists the fields. Internal ids and the logout token digest are left out. Pass only ids the product derived itself: an identity matched by `publicIds` is exported only when it belongs to `userId` or to nobody, and a logout record only when it names one of the person's own subjects (subject-less records are attributed by inference and stay out of the export, though the eraser removes them). Passing an organisation ID throws `OrganisationScopeUnsupportedException`.

### Settings from the database

Externa and Excubia App keep their OIDC settings in a settings table. Bind your own repository after the package provider:

```php
$this->app->bind(ProviderConfigurationRepositoryContract::class, DatabaseOidcSettingsRepository::class);
```

### Advanced configuration

Older published configuration files and caches get the shipped defaults for
missing keys, even when an entire nested section is empty. Lists and role
maps are replaced as a whole. An invalid published value stops application
boot with an error naming its `oidc.*` key and the expected type. An explicit
`null` keeps the fallback for optional strings or disables the back-channel
rejection limit when set on `oidc.backchannel_logout.rejected_requests_per_minute`.

| Config key | Default | Meaning |
| --- | --- | --- |
| `oidc.allowed_domains` | `[]` | JIT only for these email domains; empty allows all. |
| `oidc.require_verified_email` | `true` | Auto-link and JIT need `email_verified: true` (**on by default**, Decision Luca, 2026-11-13). Turn off only for an IdP whose emails the organisation controls (Entra ID sends no `email_verified`). |
| `oidc.home` / `oidc.login_url` | `/` / `/login` | Where a successful and a failed SSO login land. Each must be a path on this app (one leading slash, no host). A new Laravel app has no `/login` route: set `oidc.login_url` to the login page your app has (`oidc:check` warns when no route matches). |
| `oidc.users.model` | `null` | The user model; `null` uses `auth.providers.users.model`. |
| `oidc.users.table` / `email_column` / `active_column` | `users` / `email` / `null` | The users table, its email column and an optional boolean "active" column. |
| `oidc.break_glass.roles` / `require_two_factor` / `query_parameter` | `['super-admin']` / `true` / `local` | SSO-only mode, see above. |
| `oidc.roles.*` | disabled | Role mapping, see above. |
| `oidc.mfa.required` / `trust_provider` / `amr_values` / `acr_values` / `request_acr_values` | `false` / `false` / `[]` / `[]` / `null` | Second factor, see above. |
| `oidc.mfa.max_age` / `require_requested_acr` | `null` / `false` | Recent login and strict `acr`, see "Second factor (MFA)". |
| `oidc.post_logout_redirect_uri` | `null` | `null` means the package return route `{APP_URL}/auth/oidc/logged-out`, which checks the logout `state`. Sent on RP-initiated logout. Must be an absolute http or https URL; another value is left out with a warning, and the user then stays on the IdP's page. |
| `oidc.logout.redirect_to` | `/` | Where the post-logout return route sends the browser: a path on this app (one leading slash, no host). |
| `oidc.userinfo` | `true` | Merge the userinfo claims into the identity. |
| `oidc.routes.enabled` / `prefix` / `middleware` | `true` / `auth/oidc` / `['web', 'guest']` | The package routes; `middleware` applies to redirect and callback. |
| `oidc.routes.except` | `[]` | Names of package routes the app registers itself (for example `['oidc.callback']`); every other package route is still registered. |
| `oidc.backchannel_logout.schedule` | `true` | Register hourly revocation pruning when `oidc.enabled` is true. |
| `oidc.backchannel_logout.rejected_requests_per_minute` | `600` | Rejected requests per minute per sender IP. Null disables the limit. |
| `oidc.backchannel_logout.revocation_ttl_seconds` | `null` | Optional minimum retention in seconds. Null uses the app's session lifetime. |
| `oidc.backchannel_logout.max_retention_seconds` | `2592000` | App-selected database retention ceiling in seconds. It must cover `session.lifetime` converted from minutes and the longest accepted logout replay window. |
| `oidc.frontchannel_logout.enabled` (no env; see SSO switches) | `false` | Turns on the front-channel logout endpoint, see above. |
| `oidc.redirect_uri` | `null` | `null` uses the named `oidc.callback` route, including a custom route prefix. If the route is absent, it uses `{APP_URL}/auth/oidc/callback`. |
| `oidc.scopes` | `openid profile email` | `openid` is always sent. Add `qiick.orgs` for Signaculum's organisation claims. |
| `oidc.token_endpoint_auth_method` | `client_secret_basic` | Or `client_secret_post`. A client without secret is a public client. |
| `oidc.id_token.algorithms` | `['RS256']` | Accepted signing algorithms; only `RS256`, `RS384`, `RS512`, `PS256`, `ES256` and `ES384` can be enabled. |
| `oidc.id_token.leeway_seconds` | `60` | Clock skew in seconds, from 0 to 300 (OIDC Core 2 says usually no more than a few minutes). |
| `oidc.id_token.trusted_audiences` | `[]` | Extra `aud` values to accept; `azp` must then be the client id. |
| `oidc.cache.store` | `null` | Cache store for discovery, JWKS and the single-use login `state`; `null` is the app's default store. With several app servers it must be a store they share (database, redis). The array driver is refused unless `APP_ENV` is `testing` (`oidc:configure` warns even then, and warns about the per-server file driver). |
| `oidc.cache.discovery_ttl_seconds` / `jwks_ttl_seconds` | `21600` / `3600` | Cache lifetimes in seconds. |
| `oidc.cache.jwks_refetch_cooldown_seconds` | `30` | Minimum seconds between JWKS refetches on an unknown `kid`, and the longest pause after discovery or the JWKS could not be read. `0` switches both off; keep it above 0 in production. |
| `oidc.http.discovery_base` (`OIDC_DISCOVERY_BASE`) | `null` | Docker: fetch discovery from this base instead of the issuer. |
| `oidc.http.server_origin` (`OIDC_SERVER_ORIGIN`) | `null` | Docker: scheme and host for the token, userinfo and JWKS calls. |
| `oidc.http.allow_private_hosts` | `false` | Local development config only. Allows private IdP hosts and plain HTTP. Cloud metadata stays blocked. |
| `oidc.http.timeout_seconds` (`OIDC_HTTP_TIMEOUT`) | `10` | Per-hop IdP timeout in seconds; `0` means no practical limit. Discovery and the JWKS never wait longer than 5 seconds. |
| `oidc.http.connect_timeout_seconds` (`OIDC_HTTP_CONNECT_TIMEOUT`) | `10` | TCP connect timeout in seconds; `0` means no practical limit. |
| `oidc.http.max_response_bytes` (`OIDC_MAX_RESPONSE_BYTES`) | `1048576` | Cap on IdP response bodies (discovery, JWKS, token, userinfo). |

### Fields for an app's settings UI

The package ships no UI. An app that edits SSO in an admin page (Externa and Excubia App keep it in a settings table, see "Settings from the database") shows the basic fields always and the advanced ones in a collapsible section, closed by default. Every advanced field is optional, defaults to the package default and validates on save, so settings stored before a field existed still boot. The first four are read from `ProviderConfigurationData`; the others are config keys the app sets at runtime from its settings.

**Basic:** enabled (`oidc.enabled`), issuer, client id, client secret (write-only: show only whether one is stored), button label, JIT (`oidc.provision_users`), auto-link (`oidc.auto_link`, with a warning that it lets the IdP take over a local account with the same verified email), SSO-only (`oidc.sso_only`), and the URIs to register at the IdP with copy buttons: redirect, post-logout redirect and back-channel logout (`oidc:configure --json` prints them).

**Advanced:**

| Field | Where | Validation |
| --- | --- | --- |
| Scopes | `ProviderConfigurationData::$scopes` (`oidc.scopes`) | non-empty strings; `openid` is always sent |
| Token endpoint auth method | `ProviderConfigurationData::$tokenEndpointAuthMethod` | `client_secret_basic` or `client_secret_post` |
| Post-logout redirect URI | `ProviderConfigurationData::$postLogoutRedirectUri` | absolute URL or empty (the package return route) |
| Recent login (`max_age`) | `ProviderConfigurationData::$maxAge` (`oidc.mfa.max_age`) | whole seconds, 0 or more, or empty |
| Require verified email | `oidc.require_verified_email` | boolean |
| Allowed email domains | `oidc.allowed_domains` | list of domains; empty allows all |
| MFA required | `oidc.mfa.required` | boolean |
| Trust IdP MFA | `oidc.mfa.trust_provider` | boolean, off by default |
| Accepted `amr` / `acr` values | `oidc.mfa.amr_values` / `acr_values` | lists of strings |
| Requested `acr_values` | `oidc.mfa.request_acr_values` | space-separated string or empty |
| Refuse a login without a requested `acr` | `oidc.mfa.require_requested_acr` | boolean |
| Role mapping | `oidc.roles.enabled` / `claim` / `organisation` / `map` / `forbidden` | see "Role mapping" |
| ID token algorithms | `oidc.id_token.algorithms` | subset of `RS256`, `RS384`, `RS512`, `PS256`, `ES256`, `ES384` |
| Trusted audiences | `oidc.id_token.trusted_audiences` | list of strings |
| Clock leeway | `oidc.id_token.leeway_seconds` | seconds, 0 to 300 |
| Fetch userinfo | `oidc.userinfo` | boolean |
| Front-channel logout | `oidc.frontchannel_logout.enabled` | boolean; show the front-channel URI to copy when on |

Next to a field, the UI can say "not supported by this IdP" from the capabilities `oidc:configure --json` reports under `identity_provider_capabilities` (for example `acr_values_supported` for the `acr` fields, `frontchannel_logout_session_supported` for front-channel logout). These hints never block saving.

### Testing your app

The package ships an in-memory IdP for apps running with `APP_ENV=testing`, so tests need no network:

```php
use Qiick\Oidc\Testing\FakeIdentityProvider;

$identityProvider = FakeIdentityProvider::fake(); // Http::fake() + config('oidc.*')
$authorizationUrl = $this->get('/auth/oidc/redirect')->headers->get('Location');
$callbackUrl = $identityProvider->authorize($authorizationUrl, ['sub' => 'user-42', 'email' => 'ada@example.com']);
$this->get($callbackUrl);
```

It checks the PKCE verifier, the code, the redirect URI and the client secret like a strict IdP, and signs `id_token`s with a key generated per test. `authorize()` also takes userinfo claims, and `logoutTokenClaims()` + `sign(..., ['typ' => 'logout+jwt'])` build back-channel logout tokens; `sign(..., isTypeOmitted: true)` leaves `typ` out of the header. `withDiscovery()`, `rotateSigningKey()`, `sign()` and `modifyTokenResponseUsing()` cover the failure cases. `rotateSigningKey(keyType: 'EC', curve: 'P-384')` and `sign(..., algorithm: 'ES384')` cover EC keys; RSA keys sign every `RS*` algorithm and `PS256`.

Pass `FakeIdentityProvider::fake(hostResolver: $resolver)` to control the IdP's DNS answers in a test. The resolver implements `Qiick\Outbound\Contracts\HostResolverContract`. The IdP transport applies its usual destination checks to the supplied answers. See [testing OIDC integrations](docs/public-api.md#testing-oidc-integrations).

## Threat model

What the package defends against, and what it leaves to the app and the IdP. Decided on 2026-11-22; this section is kept in step with the code.

**Trusted:** the IdP's signing keys published at its `jwks_uri`, the issuer configured by the app, the app key (`APP_KEY`), the app's database and its config. **Not trusted:** the browser and every query parameter it carries, the userinfo response (unsigned), the IdP's network responses until validated, and any URL in the discovery document.

| Threat | Defence |
| --- | --- |
| Forged or replayed login response | `state` checked and single-use per pending login (at most five per session, ten minutes each); PKCE `S256` on every login (RFC 7636); `nonce` bound to the `id_token` (OIDC Core 3.1.3.7); RFC 9207 `iss` checked whenever present, and required when the IdP advertises it. |
| Forged or substituted `id_token` | Signature through the IdP's JWKS with an allowlist of algorithms (never `none` or HMAC), RSA keys of 2048 bits or more, EC keys on their own curve; `iss`, `aud`, `azp`, `exp`, `iat`, `at_hash`, `auth_time` against `max_age`; a `crit` header is refused. |
| Substituted userinfo | Its `sub` must equal the `id_token` `sub` (OIDC Core 5.3.4). A claim in the `id_token` always wins over userinfo, and `amr`, `acr`, `auth_time`, `sid`, `azp` and `nbf` are never taken from userinfo. |
| Account takeover through email | Auto-link is off by default and requires provider verification under the default policy. Verification applies to the address it accompanies. Auto-link requires one matching local account with a verified local address, for every user model. Enable auto-link only for an IdP that controls email ownership. A unique key allows each local user to link at most one identity per issuer, including concurrent first logins. |
| MFA bypass | Trust in IdP MFA is off by default. Once the app opts in, the provider must return a signed `amr` or `acr` from the app's allowlist and satisfy any requested `acr`. Fortify prompts users who enabled TOTP voluntarily when signed proof is absent. If a required local challenge cannot start, OIDC refuses the login and logs the reason with a request identifier. |
| A logout that is lost | Back-channel and front-channel logouts are stored in `oidc_logout_revocations` before the endpoint answers. **The table is the source of truth; the cache is only an accelerator**, so `cache:clear`, eviction or one cache per server never loses a logout. A failed table read ends the session (fail closed). |
| Forged front-channel logout | The feature is off by default. The issuer must match the configured issuer. The matching `sid` is the sole proof of the browser notice. Someone who obtains a valid SID can terminate the local sessions tied to it. The effect is limited to session denial of service. Each new `sid` writes one row, which stays until it expires and the hourly prune removes it. The endpoint accepts 60 requests per minute from one address. |
| Replayed `logout_token` | The unique `(issuer, replay_key)` index prevents reuse of the signed token's `jti` for its validation window; a row written under a legacy key format counts as the same claim ([docs/stored-formats.md](./docs/stored-formats.md)). Front-channel revocations use a separate key namespace. |
| Suppression of legitimate back-channel logout | The per-sender-IP limit counts only rejected requests. Above the limit, cached discovery and a shared JWKS cooldown still let signed logouts use refreshed keys. Configure trusted proxies as described in [Back-channel logout](#back-channel-logout). |
| Session theft from storage | The package encrypts the stored `id_token` with the app key even when Laravel's `SESSION_ENCRYPT` is `false`. Enable `SESSION_ENCRYPT` in the host app to encrypt the entire stored session, including other session data. An unknown OIDC payload version ends the session. |
| SSRF through discovery | Every server-side call (discovery, JWKS, token, userinfo) goes through `qiick/laravel-outbound`: https only, private, loopback and metadata addresses refused (unless `oidc.http.allow_private_hosts`, which still blocks metadata), the resolved address pinned, response size and time capped. |
| Open redirect after login or logout | `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` come from config only and must be a path on this app: another value stops the boot, and one set later at runtime is replaced by the default with a warning. The post-logout return route also checks the logout `state` cookie. |
| Spoofed `Host` header | With `oidc.redirect_uri` and `oidc.post_logout_redirect_uri` unset, both URIs come from `route()` and follow the host of the request. The IdP refuses a URI that is not registered exactly. In production, limit the accepted hosts with Laravel's `TrustHosts` middleware or the web server, or set `oidc.redirect_uri`. |
| Lock-out by a broken IdP | Break-glass accounts have a configured role and confirmed second factor. The SSO-only check runs on every session login, including custom login callbacks. Turning SSO off restores local login. |
| Secrets in logs | Tokens, codes, secrets and full claim sets are never logged; the client secret is never printed by `oidc:configure`. The data objects that carry the client secret or a token (`ProviderConfigurationData`, `AuthenticatedIdentityData`) keep it out of `dump()`, `var_dump()`, `print_r()`, `var_export()`, array casts and stack traces. A database error during the callback or front-channel logout is logged with its exception class and code only, because its message repeats the query bindings. **Limit:** the IdP calls go through the app's shared HTTP client, so Laravel's `RequestSending` and `ResponseReceived` events carry the client secret (`Authorization: Basic` or the `client_secret` form field), the authorization code, the PKCE verifier, the tokens in the token response and the bearer token of the userinfo call. An app must not record outgoing request headers and bodies for the IdP host (Telescope's HTTP client watcher, a debug bar, an APM agent), or must redact them. |

**Out of scope, left to the app or the IdP:**

- A compromised IdP or a stolen IdP signing key: the package trusts what the IdP signs.
- The app's own login, second factor and session hardening (cookie flags, session lifetime, `APP_KEY` rotation with `APP_PREVIOUS_KEYS`).
- Rate limiting of the login redirect and callback routes: add `throttle` to `oidc.routes.middleware` or the app's route group if needed.
- Run Laravel's scheduler so the hourly prune can remove expired logout revocations.
- Clock drift beyond `oidc.id_token.leeway_seconds`.

## Migrating Externa and Excubia App

[`docs/MIGRATION.md`](./docs/MIGRATION.md) replaces the copied Socialite client step by step. It covers the behaviour changes to announce, `oidc:import-legacy-subjects` for `users.oidc_sub`, settings from the database, provisioning, 2FA, SSO-only mode, the login page, logout, the files to delete and the tests.

## Documentation

- [Upgrade guide](./UPGRADING.md)
- [Dependency register](./docs/dependencies.md)

## Development

```bash
composer install
composer test      # Pest + Testbench
composer lint      # Pint
composer analyse   # PHPStan, level max
```

The default suite never uses the network. The end-to-end tests against real IdPs run in CI (`keycloak`, `signaculum`, `zitadel`) and locally with Docker:

```bash
docker run -d --name laravel-oidc-keycloak -p 8180:8080 \
  -v "$PWD/tests/Fixtures/Keycloak:/opt/keycloak/data/import:ro" \
  quay.io/keycloak/keycloak:26.2 start-dev --import-realm
KEYCLOAK_URL=http://localhost:8180 vendor/bin/pest --group=keycloak

bash tests/Fixtures/signaculum/prepare.sh   # Signaculum from a sibling checkout
source "${TMPDIR:-/tmp}/laravel-oidc-signaculum-run/env.sh"
vendor/bin/pest --group=signaculum

bash tests/Fixtures/zitadel/prepare.sh   # Zitadel v4.16.0 + Postgres 17.10
source "${TMPDIR:-/tmp}/laravel-oidc-zitadel-run/env.sh"
vendor/bin/pest --group=zitadel
```

## Contributing and security

See [CONTRIBUTING.md](./CONTRIBUTING.md). Report vulnerabilities privately, as described in [SECURITY.md](./SECURITY.md). Every security check, with its spec and the tests that refuse a bad value, is listed in [`docs/security-checklist.md`](./docs/security-checklist.md).

The package passes the OpenID Foundation conformance suite's relying-party plans (Basic, Config, RP-initiated, back-channel and front-channel logout). Results, the local harness and the certification path are in [`docs/conformance/openid.md`](./docs/conformance/openid.md).

## License

MIT. See [LICENSE](./LICENSE).

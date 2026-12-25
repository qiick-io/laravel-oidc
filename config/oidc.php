<?php

declare(strict_types=1);
use Illuminate\Support\Env;

/*
 * qiick/laravel-oidc configuration.
 *
 * Every value here is a default. An app that keeps its OIDC settings in the
 * database (Externa, Excubia App) overrides them at runtime; the env vars are
 * for automated and agent-driven setups. Keys that are durations end with their
 * unit (`_seconds`).
 */

/*
 * The variables renamed during the betas, and the SSO switches that became
 * settings, are no longer read. Ignoring one would fail open: `OIDC_SSO_ONLY=true`
 * would silently leave SSO-only mode off, and `OIDC_FRONTCHANNEL_LOGOUT=true`
 * front-channel logout. (`OIDC_ENABLED`, `OIDC_PROVISION_USERS` and
 * `OIDC_AUTO_LINK` fail closed when ignored, so they are not refused.) So a
 * removed name that is present, with any value (`null` and empty included),
 * stops the load of this file: every uncached boot, `config:cache` and
 * `oidc:check` fail with the name to use. A config cache built after the
 * upgrade therefore never holds a legacy name. This is where Laravel itself
 * reads the environment; the provider loads this file on every boot, also
 * when the app published its own copy.
 */
foreach (['OIDC_ONLY', 'OIDC_JIT', 'OIDC_SSO_ONLY', 'OIDC_FRONTCHANNEL_LOGOUT'] as $removedVariable) {
    // The raw repository, not env(): env() turns `null` and `(null)` into PHP null.
    if (Env::getRepository()->get($removedVariable) !== null) {
        throw new InvalidArgumentException("The environment variable {$removedVariable} is no longer read: SSO switches are application settings (SsoSettingsContract); remove it (see UPGRADING.md).");
    }
}

if (Env::getRepository()->get('OIDC_ALLOW_PRIVATE_HOSTS') !== null) {
    throw new InvalidArgumentException('Remove OIDC_ALLOW_PRIVATE_HOSTS and use oidc.http.allow_private_hosts in local development config (see UPGRADING.md).');
}

return [

    /*
     * Turns the SSO login on. Off by default: every qiick app works fully
     * standalone with local login. This switch and `provision_users`,
     * `auto_link`, `sso_only` and `frontchannel_logout.enabled` read no
     * environment variable: they are the defaults of the bound
     * SsoSettingsContract, which a product connects to audited settings in
     * its UI.
     */
    'enabled' => false,

    /*
     * The issuer identifier, exactly as the IdP publishes it in its discovery
     * document and in the `iss` claim (no trailing slash added or removed).
     */
    'issuer' => env('OIDC_ISSUER'),

    'client_id' => env('OIDC_CLIENT_ID'),

    /*
     * Null for a public client (PKCE only). Never commit a real secret.
     */
    'client_secret' => env('OIDC_CLIENT_SECRET'),

    /*
     * Text of the SSO button on the login page. Null lets the app pick its
     * own default ("Sign in with SSO").
     */
    'button_label' => env('OIDC_BUTTON_LABEL'),

    /*
     * Just-in-time provisioning: create a local user on the first SSO login.
     * Off by default.
     */
    'provision_users' => false,

    /*
     * Link an SSO identity to an existing local user with the same email,
     * verified at the IdP and in the app (`email_verified_at`). Off by default:
     * turn it on only for an IdP that does not let users choose an arbitrary
     * email, or it becomes an account takeover path.
     */
    'auto_link' => false,

    /*
     * SSO-only mode: hide the password form. A local break-glass admin can
     * always sign in with password and 2FA, so a broken IdP never locks out
     * the owner.
     */
    'sso_only' => false,

    /*
     * Where the IdP sends the browser back. Null uses the named `oidc.callback`
     * route if registered, or `{APP_URL}/auth/oidc/callback` otherwise.
     */
    'redirect_uri' => null,

    /*
     * JIT provisioning only for these email domains (for example
     * ['example.com']). Empty allows every domain.
     */
    'allowed_domains' => [],

    /*
     * Auto-link and JIT need `email_verified: true` from the IdP. Microsoft
     * Entra ID sends no `email_verified` claim; turn this off only for an IdP
     * whose emails are verified by the organisation (never for an IdP where
     * users pick their own address). Logins of already linked users never
     * depend on the email.
     */
    'require_verified_email' => true,

    /*
     * Use Laravel's "remember me" cookie for SSO logins. Off by default: the
     * IdP session is the long-lived one, and a remember cookie would outlive
     * a back-channel logout.
     */
    'remember' => false,

    /*
     * Where the user lands after an SSO login (`redirect()->intended()`), and
     * where a failed SSO login sends the user, with the message in the
     * `email` error bag key. Both must be a path on this app (one leading
     * slash, no host), or the boot stops. A new Laravel app has no `/login`
     * route: point `login_url` at the login page your app really has.
     */
    'home' => '/',

    'login_url' => '/login',

    'users' => [

        /*
         * The Eloquent user model. Null uses `auth.providers.users.model`.
         */
        'model' => null,

        'table' => 'users',

        'email_column' => 'email',

        /*
         * A boolean column; users with false there cannot sign in through
         * SSO. Null when the app has no such column. Externa and Excubia App
         * use `is_active`.
         */
        'active_column' => null,

    ],

    /*
     * The local accounts that can still sign in with a password in SSO-only
     * mode (`sso_only`), so a broken IdP never locks out the owner. A user
     * qualifies with one of `roles` and, when `require_two_factor` is on, a
     * confirmed second factor (Fortify `two_factor_confirmed_at`, or
     * `two_factor_secret` when the app does not confirm 2FA).
     *
     * The password form stays hidden in SSO-only mode; add
     * `?{query_parameter}=1` to the login URL to show it.
     */
    'break_glass' => [

        'roles' => ['super-admin'],

        'require_two_factor' => true,

        'query_parameter' => 'local',

    ],

    /*
     * Role mapping, run at every SSO login before the user is signed in.
     * Off by default. The IdP can only grant and revoke the app roles listed
     * as values of `map`; every other local role is left alone, and
     * `super-admin` can never be granted (break-glass stays local).
     *
     * Signaculum (`qiick.orgs` scope) sends `orgs: [{id, slug, roles: [...]}]`:
     * set `claim` to `orgs` and `organisation` to the immutable id of the org
     * this app belongs to. Other IdPs send a flat list of role or group names,
     * for example Keycloak `realm_access.roles` or Entra ID `roles`: set
     * `claim` to that path and leave `organisation` null.
     *
     * Without the claim in the login, local roles stay as they are.
     */
    'roles' => [

        'enabled' => false,

        'claim' => 'orgs',

        'organisation' => null,

        /*
         * IdP role => app role, or a list of app roles. For example Externa:
         * ['owner' => 'admin', 'admin' => 'admin', 'member' => 'editor'].
         * Give every entry its key: after a numeric role such as '1001', PHP reads
         * an entry without one as the IdP role '1002', and no check can notice.
         */
        'map' => [],

        /*
         * App roles the mapping may never grant, on top of `super-admin`.
         */
        'forbidden' => [],

    ],

    /*
     * The default preserves a user's self-enrolled Laravel Fortify TOTP.
     * Enable provider trust and list its accepted signed `amr` (RFC 8176) or
     * `acr` values to let its MFA satisfy the app's second factor.
     */
    'mfa' => [

        'required' => false,

        'trust_provider' => false,

        'amr_values' => [],

        /*
         * Accepted `acr` values that count as MFA (Signaculum: `urn:qiick:loa:mfa`).
         * Password-only Signaculum value is `urn:qiick:loa:pwd` and is not listed here.
         */
        'acr_values' => [],

        /*
         * Sent as `acr_values` on the authorization request to ask the IdP
         * for a stronger login (for example Keycloak step-up or Signaculum
         * `urn:qiick:loa:mfa`). Null sends nothing.
         */
        'request_acr_values' => null,

        /*
         * Sent as `max_age` (seconds) to ask the IdP for a recent login. When
         * it is sent, the id_token must carry `auth_time`, and a login older
         * than max_age plus `id_token.leeway_seconds` is refused (OIDC Core 3.1.2.1,
         * 3.1.3.7 step 13). Null sends nothing.
         */
        'max_age' => null,

        /*
         * When the login asked for an `acr` (acr_values or the claims
         * parameter), refuse an id_token whose `acr` is missing or not one of
         * the requested values. Off by default: such a login then only counts
         * as "MFA not proven" and the app's own second factor runs.
         */
        'require_requested_acr' => false,

    ],

    /*
     * Where the IdP sends the browser after RP-initiated logout. Null means
     * the package route `{APP_URL}/auth/oidc/logged-out`, which checks the
     * logout `state` and then redirects to `logout.redirect_to`. It must be
     * registered at the IdP as a post-logout redirect URI (`oidc:configure`
     * prints it). An explicit URI here skips the state check.
     */
    'post_logout_redirect_uri' => null,

    'logout' => [

        /*
         * Where the post-logout return route sends the browser. Taken from
         * config only, never from the request, and must be a path on this
         * app (one leading slash, no host).
         */
        'redirect_to' => '/',

    ],

    /*
     * Fetch the userinfo endpoint after the code exchange and merge its claims
     * under the id_token claims (the signed id_token wins on any conflict).
     * Turn off only for an IdP that puts every claim in the id_token. Keep it
     * on for Signaculum: it releases the profile and email claims at userinfo
     * only (OIDC Core 5.4), so without userinfo every login that needs an
     * email is refused with `email_not_released`.
     */
    'userinfo' => true,

    /*
     * The package registers its routes under this prefix: `GET {prefix}/redirect`,
     * `GET {prefix}/callback`, `POST {prefix}/backchannel-logout` and (when
     * enabled) `GET {prefix}/frontchannel-logout`. The path matches the routes
     * Externa and Excubia App already use.
     */
    'routes' => [

        'enabled' => true,

        'prefix' => 'auth/oidc',

        /*
         * Middleware of the redirect and callback routes. Logout endpoints
         * never get a session or CSRF middleware.
         */
        'middleware' => ['web', 'guest'],

        /*
         * Named package routes the app registers itself (for example
         * ['oidc.callback']). Every other package route still registers, so an app can own one route
         * without losing the rest.
         */
        'except' => [],

    ],

    'backchannel_logout' => [

        /* Schedule hourly revocation pruning, also while OIDC is off. */
        'schedule' => true,

        /* Rejected requests per minute per sender IP. Null disables the limit. */
        'rejected_requests_per_minute' => 600,

        /*
         * How long a back-channel logout is remembered, in seconds. It must
         * cover the longest OIDC session. Null uses `session.lifetime`.
         */
        'revocation_ttl_seconds' => null,

        /*
         * App-selected ceiling for durable logout records in seconds (default 30 days).
         * Choose it to cover the session lifetime and the longest accepted logout replay window.
         */
        'max_retention_seconds' => 30 * 24 * 60 * 60,

    ],

    /*
     * Front-channel logout (OIDC Front-Channel Logout 1.0). Off by default:
     * back-channel covers server sessions; turn on only when the IdP is
     * registered with frontchannel_logout_session_required, so it sends `iss` and `sid`.
     */
    'frontchannel_logout' => [

        'enabled' => false,

    ],

    /*
     * Scopes requested on login. `openid` is always sent. Add provider
     * specific scopes here, for example `qiick.orgs` for Signaculum's
     * organisation and role claims.
     */
    'scopes' => ['openid', 'profile', 'email'],

    /*
     * How a confidential client authenticates at the token endpoint:
     * `client_secret_basic` (the OIDC default) or `client_secret_post`.
     * A client without a secret is a public client and sends only its id.
     */
    'token_endpoint_auth_method' => 'client_secret_basic',

    'id_token' => [

        /*
         * Signing algorithms accepted for the id_token. Asymmetric only:
         * `none` and the HS* family are never accepted.
         */
        'algorithms' => ['RS256'],

        /*
         * Clock skew tolerated on `exp`, `iat` and `nbf`, in seconds, from 0
         * to 300. OIDC Core 2 says usually no more than a few minutes.
         */
        'leeway_seconds' => 60,

        /*
         * Audiences besides the client id that may appear in `aud`. OIDC Core
         * 3.1.3.7 rejects a token with an untrusted extra audience.
         */
        'trusted_audiences' => [],

    ],

    'cache' => [

        /*
         * Cache store for discovery and JWKS. Null uses the default store.
         */
        'store' => null,

        'discovery_ttl_seconds' => 6 * 60 * 60,

        'jwks_ttl_seconds' => 60 * 60,

        /*
         * Minimum seconds between two JWKS refetches triggered by an unknown
         * `kid`, so forged tokens cannot make the app hammer the IdP. Also the
         * longest pause after discovery or the JWKS could not be read, so an
         * outage does not hold every PHP worker. 0 switches both off.
         */
        'jwks_refetch_cooldown_seconds' => 30,

    ],

    'migrations' => [

        /*
         * Load the package migrations (`user_identities`,
         * `oidc_logout_revocations`). Turn off when the app publishes them
         * with the `oidc-migrations` tag or creates the tables itself.
         */
        'load' => (bool) env('OIDC_MIGRATIONS_LOAD', true),

    ],

    'http' => [

        /*
         * Per-hop timeout for IdP calls (seconds). `0` means no practical limit
         * (mapped to a 24h ceiling so outbound's ≥1s contract still holds).
         */
        'timeout_seconds' => (int) env('OIDC_HTTP_TIMEOUT', 10),

        /*
         * TCP connect timeout for IdP calls (seconds). `0` means no practical
         * limit (same ceiling as timeout). Defaults to 10s as before.
         */
        'connect_timeout_seconds' => (int) env('OIDC_HTTP_CONNECT_TIMEOUT', 10),

        /*
         * Cap on IdP response bodies (discovery, JWKS, token, userinfo).
         * Enforced by qiick/laravel-outbound's PinnedHttpClient.
         */
        'max_response_bytes' => (int) env('OIDC_MAX_RESPONSE_BYTES', 1_048_576),

        /*
         * Docker and lab setups where the app reaches the IdP under another
         * host than the browser does. `discovery_base` replaces the issuer
         * when fetching discovery; `server_origin` replaces the scheme and
         * host of the endpoints the server calls (token, userinfo, JWKS).
         */
        'discovery_base' => env('OIDC_DISCOVERY_BASE'),

        'server_origin' => env('OIDC_SERVER_ORIGIN'),

        /*
         * Local development only. Allow private, loopback and link-local
         * IdP addresses and plain HTTP together. Cloud metadata stays blocked.
         */
        'allow_private_hosts' => false,

    ],

];

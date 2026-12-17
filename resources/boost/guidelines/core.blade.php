## Qiick Laravel OIDC

OpenID Connect sign-in, user linking and logout for Laravel. Once the RC is published, install with `composer require 'qiick/laravel-oidc:^1.0.0-rc.1' 'qiick/laravel-outbound:^1.0.0-rc.1'`, publish `oidc-config` and run the migrations.

- Use the package flow and preserve state, nonce, PKCE S256, asymmetric signatures and SSRF checks. Set `oidc.http.allow_private_hosts` only in local development config.
- Identify a remote user by `(issuer, sub)`. Leave auto-link off by default and enable it only for a trusted provider with verified email.
- Control enablement through `Qiick\Oidc\Contracts\SsoSettingsContract`. Keep a local break-glass account with a confirmed second factor before enabling SSO-only mode.
- Limit role mapping to the app's approved roles. Never map `super-admin` or break-glass roles.
- For a custom `SecondFactorChallengeContract`, call `SsoLoginAuthorizationService::recordSecondFactor()` before the `Auth::login()` that ends the challenge.

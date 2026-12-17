---
name: qiick-oidc-configure-provider
description: Configure an OpenID Connect provider with Qiick Laravel OIDC.
---

# Configure an OpenID Connect provider

1. Register the application with its IdP. Supply the issuer, client ID and securely sourced client secret to `php artisan oidc:configure --issuer=… --client-id=… --client-secret=… --json` for a preflight check.
2. Register the redirect and logout URIs printed under `register_at_identity_provider`. Add the front-channel URI only when that option is enabled.
3. Configure credentials through the application's secret management and enable SSO in its settings. Wire the sign-in link to `route('oidc.redirect')` and use `\Qiick\Oidc\Services\SsoOnlyModeService::loginOptions()` for its display state.
4. Test with `\Qiick\Oidc\Testing\FakeIdentityProvider::fake()`. Exercise a successful callback, a refusal for an identity without an allowed account link, and the local break-glass path if SSO-only mode is used.
5. Run `php artisan oidc:check` in the deploy pipeline after configuring the active IdP.

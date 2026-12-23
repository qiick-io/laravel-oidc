### Security

- **Landing pages stay on the app.** `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` accepted absolute and protocol-relative URLs, so a wrong config value made the login and logout redirects leave the app. Each must now be a path on this app. Another value stops the boot, and one set later at runtime is replaced by the default with a warning.
- **Clock leeway is capped at 300 seconds.** `oidc.id_token.leeway_seconds` had no maximum, so a large value accepted long-expired tokens. A larger value now stops the boot, and one set later at runtime counts as 300.

### Added

- `oidc:check` and `oidc:configure` report a `login page` check, which warns when no route matches `oidc.login_url`. A new Laravel app has no `/login` route.

### Fixed

- The migration guide passes the issuer exactly as the IdP publishes it, and the public API page says that migrations are forward-only from the first 1.0 release candidate.

### Upgrade notes

- Set `oidc.home`, `oidc.login_url` and `oidc.logout.redirect_to` to paths with one leading slash, such as `/dashboard`. Replace an absolute URL, a path without the slash or an empty value. At runtime use `route('dashboard', absolute: false)`.
- Set `oidc.id_token.leeway_seconds` to 300 or less.

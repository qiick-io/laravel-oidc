### Fixed

- **A wrong host setting no longer breaks every page.** With a `session.lifetime` that was not an integer, or an `oidc.cache.store` that `config/cache.php` does not define, every `web` request answered 500, also with SSO off. The package now accepts a digit string such as an uncast `env('SESSION_LIFETIME')`. Other wrong values stop the boot when `oidc.enabled` is on, and `oidc:check` reports them also while SSO is off. `oidc:configure` lists them as a failed `host settings` check.
- **The `cookie` session driver is reported.** It cannot hold an SSO session, so a login succeeded and was gone on the next request. `oidc:check` and `oidc:configure` now fail for it, and the README names the requirement.

### Upgrade notes

- Run `php artisan oidc:check` before you deploy. If it names `session.lifetime` or the cache store, correct that setting. If it names the session driver, set `SESSION_DRIVER` to `database`, `redis` or `file`.

### Removed

- **Breaking: `oidc.remember` is gone.** An SSO login never sets the remember-me cookie: the IdP cannot end a session that the cookie restored, and a logout token without `sub` leaves the cookie valid. A config that still has the key, with any value, stops the boot with a hint. `oidc:check` also reports a key set at runtime.
- **Breaking: `SecondFactorChallengeContract::challenge()` loses its `$shouldRemember` parameter.** With `oidc.remember` gone it could only be `false`. An app class that still requires it stops with a PHP fatal error.

### Changed

- **Role mapping logs one warning when the login has no readable role claim.** The roles already assigned stay, as before.

### Upgrade notes

- Delete `remember` from `config/oidc.php` and clear the configuration cache before you update. If the option was on, end the cookies already set as [UPGRADING.md](UPGRADING.md) describes.
- If your app implements `SecondFactorChallengeContract`, remove `$shouldRemember` from `challenge()`, or give it the default `false` before you update.

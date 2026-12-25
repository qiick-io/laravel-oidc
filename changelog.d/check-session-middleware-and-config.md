### Added

- `oidc:check` and `oidc:configure` warn when a middleware group uses the Laravel session without `EnsureOidcSessionIsActiveMiddleware`, for example `api` with Sanctum's `statefulApi()`. A user the IdP signed out stays signed in there.
- They also warn when `oidc.remember` is on, and fail when `oidc.post_logout_redirect_uri` is not an absolute http or https URL.

### Changed

- The README and the config file say what `oidc.remember` costs: the IdP cannot end a session that the remember-me cookie restored, and a logout token without `sub` leaves the cookie valid.

### Fixed

- `RpInitiatedLogoutService::endSessionUrl()` leaves out a post-logout URI that is not an absolute http or https URL, also one from an app's own provider repository, and logs a warning. It was sent to the identity provider as it was.
- A very large `oidc.http.timeout_seconds` or `oidc.http.connect_timeout_seconds` counts as 24 hours. It threw a `TypeError` on the first request to the IdP.

### Upgrade notes

- If `oidc.post_logout_redirect_uri` holds a relative path, replace it with the absolute URL registered at the identity provider. `oidc:check` now fails for it, and the logout request leaves it out.

### Added

- `oidc:check` and `oidc:configure` warn when a middleware group uses the Laravel session without `EnsureOidcSessionIsActiveMiddleware`, for example `api` with Sanctum's `statefulApi()`. A user the IdP signed out stays signed in there.
- They also warn when `oidc.remember` is on, and fail when `oidc.post_logout_redirect_uri` is not an absolute http or https URL.

### Changed

- The README and the config file say what `oidc.remember` costs: the IdP cannot end a session that the remember-me cookie restored, and a logout token without `sub` leaves the cookie valid.

### Fixed

- A very large `oidc.http.timeout_seconds` or `oidc.http.connect_timeout_seconds` counts as 24 hours. It threw a `TypeError` on the first request to the IdP.

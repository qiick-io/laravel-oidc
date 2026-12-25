### Added

- `oidc:check` and `oidc:configure` warn when a middleware group uses the Laravel session without `EnsureOidcSessionIsActiveMiddleware`, for example `api` with Sanctum's `statefulApi()`. A user the IdP signed out stays signed in there.
- They also fail when `oidc.post_logout_redirect_uri` is not an absolute http or https URL.

### Fixed

- `RpInitiatedLogoutService::endSessionUrl()` leaves out a post-logout URI that is not an absolute http or https URL, also one from an app's own provider repository, and logs a warning. It was sent to the identity provider as it was.
- A very large `oidc.http.timeout_seconds` or `oidc.http.connect_timeout_seconds` counts as 24 hours. It threw a `TypeError` on the first request to the IdP.

### Upgrade notes

- If `oidc.post_logout_redirect_uri` holds a relative path, replace it with the absolute URL registered at the identity provider. `oidc:check` now fails for it, and the logout request leaves it out.

### Fixed

- **SSO sessions end when SSO is turned off.** They stayed open until they expired, while the logout endpoint answered 404, so the IdP could no longer end them. `EnsureOidcSessionIsActiveMiddleware` now ends such a session on its next request. Local sessions stay, and settings that cannot be read sign nobody out.
- **Expired logout records are pruned while SSO is off.** The hourly `oidc:prune-logout-revocations` was skipped, so rows with `sub`, `sid` and `jti` stayed past their expiry.

### Upgrade notes

- Turning SSO off now signs out every user who signed in through SSO, including the administrator who turns it off. Say so next to the switch in your settings page.

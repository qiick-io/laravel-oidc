### Removed

- **`ProviderConfigurationData::$clientSecret`.** The property deprecated in `1.0.0-rc.13` is removed, as announced. Call `clientSecret()` instead. See [UPGRADING](./UPGRADING.md).

### Security

- **Database errors in the SSO callback and front-channel logout.** A database error while linking or provisioning a user no longer reaches the app's exception handler, whose message repeated the query bindings (name, email, password hash, issuer and `sub`). The package logs the exception class and code only and sends the user back to the login page with the generic SSO message. A database error while storing a front-channel logout is logged the same way and answers `400`.
- **Database errors in erasure, export and role mapping.** `OidcEraser` and `OidcExporter` now also hide a `DeadlockException` or any other `PDOException`, not only a `QueryException`, so a deadlock inside the caller's transaction no longer carries the issuer and `sub` bindings. When the Spatie role synchronization hits a database error, it logs the role, the exception class and the code instead of the message.

### Changed

- **Docs.** The README threat model says that Laravel's HTTP client events carry the client secret and the tokens, and what an app must do about it. The public API page names `SsoOnlyModeService::isActive()`, `AuthenticatedIdentityData::claim()`, `ProviderConfigurationData::isPublicClient()` and `PersonNameData::fullName()`, and lists the other public members that stay internal.

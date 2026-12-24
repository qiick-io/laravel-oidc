### Fixed

- **Parallel back-channel logouts on SQLite are no longer lost.** With Laravel's default SQLite settings some of them answered 500 with `database is locked`, and those sessions stayed signed in. The package now waits and tries again, also when it replaces the user's remember token. If the database is still unavailable, the endpoint answers 503 with `Retry-After`. The README lists the SQLite settings to use.
- **A logout that arrives while the identity provider is unreachable answers 503.** It answered 400, which tells the identity provider not to send it again.

### Security

- **`logout_token` is read from the request body only.** A token in the query string was accepted and could end up in access logs.

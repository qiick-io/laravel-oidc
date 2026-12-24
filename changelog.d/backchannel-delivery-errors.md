### Fixed

- **Parallel back-channel logouts on SQLite are no longer lost.** With Laravel's default SQLite settings some of them answered 500 with `database is locked`, and those sessions stayed signed in. The package now waits and tries again, also when it replaces the user's remember token. If the database is still unavailable, the endpoint answers 400 instead of 500, as Back-Channel Logout 1.0 §2.8 asks for a failed logout, and stores nothing. The README lists the SQLite settings to use.

### Security

- **`logout_token` is read from the request body only.** A token in the query string was accepted and could end up in access logs.

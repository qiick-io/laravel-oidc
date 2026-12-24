### Fixed

- **Erasing a user no longer slows down with every stored logout.** The eraser made one cache lookup for each session-only logout of the issuer, inside its transaction. With 200,000 such rows one erasure took 31 seconds on PostgreSQL. It now reads them in batches before the transaction, and inside it reads and locks only the person's rows. The report counts the same rows and cache entries.

### Removed

- The query scope `OidcLogoutRevocation::attributableTo()` (`scopeAttributableTo`). It was not documented, and only the eraser used it.

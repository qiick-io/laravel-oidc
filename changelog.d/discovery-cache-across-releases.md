### Fixed

- **Rollbacks and rolling deploys.** A discovery document cached by a newer release with one more field made every login and logout answer 500 until the cache entry expired. Unknown fields are now ignored, and a cached document with a missing or changed field is read from the identity provider again.

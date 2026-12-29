### Added

- **Custom IdP DNS in tests.** Pass `hostResolver` to `FakeIdentityProvider::fake()` to supply deterministic DNS answers through the IdP transport's usual destination checks.

### Changed

- **Fake identity provider.** Construction and use now require `APP_ENV=testing`.

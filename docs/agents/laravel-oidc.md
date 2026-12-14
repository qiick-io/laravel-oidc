# Laravel OIDC repository rules

Read before changing OIDC protocol behaviour, provider integration, public contracts, migrations, tests or package CI.

## Protocol and security

- The accepted 2026-11-05 Signaculum SSO design in the knowledge base (`projects/qiick/research/`), sections 3 and 4, defines the protocol profile and client behaviour. See the [README protocol profile](../../README.md#protocol-profile) for its in-repo summary. Raise any apparent wire-contract error with the maintainer before changing behaviour.
- The package replaces the client implementations used by Externa and Excubia App. It adds PKCE, nonce, ID token validation, logout, role mapping, SSO-only mode and MFA through `amr` and `acr`.
- Support any standard provider, including Keycloak, Zitadel, Authentik, Entra ID, Google and Signaculum. Keep provider-specific details such as `orgs`, `qiick.orgs` and non-standard `amr` values behind configuration or mapping. Keep the descriptive package name without a Latin product name. Keep names such as Signaculum out of class names and user-facing strings.
- Preserve the full authentication boundary. Prove with negative tests that invalid signatures, `iss`, `aud`, `exp`, `iat`, `nonce`, `state`, PKCE values, SSRF targets and redirect targets are refused. Use `Http::fake()` and the in-test fake identity provider. Generate test keys at test time.
- Cite the applicable specification section in the PHPDoc for each security check, such as OIDC Core 3.1.3.7 or RFC 7636. Never log tokens, codes, secrets or full claim sets.

## Repository layout

- `config/oidc.php` defines defaults and `OIDC_*` environment variables. `routes/oidc.php` mounts the package routes under `oidc.routes.prefix`.
- `database/migrations/` holds `user_identities` and `oidc_logout_revocations`. Migrations are forward-only from the first 1.0 release candidate. The earlier v0.x tags predate that freeze. See the [migration decision](../decisions/2026-11-30-migration-freeze-starts-at-1-0-rc.md).
- `resources/boost/` ships Laravel Boost guidelines to consuming apps. [Migration guidance](../MIGRATION.md) covers Externa and Excubia App.
- `src/Console/` contains commands such as `oidc:configure`. `src/Contracts/` contains consumer-bound interfaces. Readonly data objects, enums, readonly events and exceptions belong in their role directories. Every package exception extends `OidcException`.
- `src/Http/` holds redirect, callback and back-channel logout controllers and session revocation middleware. `src/Listeners/` completes SSO after app two-factor authentication. `src/Laravel/` holds the auto-discovered `OidcServiceProvider`.
- `src/Models/` contains `UserIdentity`. `src/Repositories/` reads provider settings from configuration. `src/Services/` handles discovery, JWKS, JWT validation and the code flow, with IdP HTTP via `qiick/laravel-outbound`. `src/Testing/` holds test doubles shipped to apps such as `FakeIdentityProvider`.
- [The naming configuration](../../tests/Arch/naming-architecture.php) adds the `Command` and `Repository` role suffixes. [Package architecture tests](../../tests/Arch/PackageArchitectureTest.php) enforce repository-specific rules.

## Verification and approvals

- Use Pest on Testbench in `tests/Feature/` and `tests/Support/PackageTestCase.php` for feature tests. Keep the repository's Pint pin below 1.33. CI defines the PHP and Laravel lowest/stable matrix in [the workflow](../../.github/workflows/ci.yml). Integration tests use the `keycloak` (Keycloak 26), `signaculum` and `zitadel` groups and prepare files with test-only credentials in `tests/Fixtures/`.
- Ask the maintainer before adding, removing or upgrading Composer dependencies, changing the PHP or Laravel floor, or changing any released public contract. That includes config keys, environment variables, routes, the `user_identities` schema, events and `oidc:configure` options.
- Ask the maintainer before work beyond the accepted design or work requiring secrets, accounts or paid services. If GitHub rejects a workflow push for missing scope, ask the maintainer to refresh the authenticated account with `gh auth refresh -h github.com -s workflow`. Never switch accounts.

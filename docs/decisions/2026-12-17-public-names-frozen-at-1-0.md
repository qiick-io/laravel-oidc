# 2026-12-17: Public names reviewed before the 1.0 freeze

The fleet naming rules (role suffixes, `organisation`, descriptive names, boolean prefixes, no private citations in comments) were checked against every class, public method, config key, environment variable, route and command of [public-api.md](../public-api.md), because a rename after `1.0.0` needs a major release. Nothing public is renamed. The exceptions below are deliberate.

| Name | Rule it departs from | Why it stays |
| --- | --- | --- |
| `Erasure\OidcEraser`, `Erasure\ErasureReport` (and its `dryRun`), `Export\OidcExporter` | Role suffix, boolean prefix | The fleet erasure and export contracts fix these names and members: every product's orchestrator calls `<Package>Eraser` and `<Package>Exporter` and reads `ErasureReport`. |
| `Testing\FakeIdentityProvider` | Role suffix | Test doubles shipped for apps start with `Fake`, the Laravel convention (`tests/Arch/PackageArchitectureTest.php`). |
| `Laravel\OidcServiceProvider`, `Repositories\*Repository`, `Factories\*Factory` | Role suffix table | Framework name, and the two package roles listed in `tests/Arch/naming-architecture.php`. |
| Boolean config keys without `is`/`has`/`can`/`should` (`oidc.enabled`, `provision_users`, `auto_link`, `sso_only`, `require_verified_email`, `userinfo`, `roles.enabled`, `mfa.required`, `mfa.trust_provider`, `mfa.require_requested_acr`, `break_glass.require_two_factor`, `routes.enabled`, `backchannel_logout.schedule`, `frontchannel_logout.enabled`, `migrations.load`, `http.allow_private_hosts`) | Boolean prefix | Laravel config keys are bare switches (`enabled`, `secure`, `strict`), the prefix rule names variables, columns, props and methods, and adopters have these keys in published config. A rename would break every install for no gain in clarity. The matching PHP members do carry the prefix (`SsoSettingsContract::isSsoOnlyEnabled()`, `LoginOptionsData::$isSsoOnly`). |
| `Services\RpInitiatedLogoutService`, `JwksService`, and the claim names `acr`, `amr`, `sid`, `sub`, `jti` in config keys, columns and the export | Descriptive names, no abbreviations | Protocol names: OpenID Connect RP-Initiated Logout 1.0, RFC 7517 and the registered JWT claim names. |
| `isJitEnabled`, a constructor argument of `Services\UserLinkingService` | Descriptive names, no abbreviations | Apps construct the service with named arguments, so the name is public. The config key and the setting say `provision_users` and `isUserProvisioningEnabled()`; the argument kept the older term. A rename would break every app that binds its own `UserLinkingService`, for no change in behaviour (the maintainer, 2026-12-26). |
| `authorization`, `synchronization` in class names | none | Only `organisation` has a fixed spelling; `authorization` is the OAuth 2.0 term (RFC 6749). |

Classes without a role suffix: `Erasure\ErasureReport`, `Erasure\OidcEraser`, `Export\OidcExporter`, `Testing\FakeIdentityProvider`. `tests/Arch/UnsuffixedClassesTest.php` fails on any other class without a role suffix and on any entry that no longer exists.

Already in line: `roles.organisation` (the `roles.organization` key was removed during the betas and stops the boot), every contract ends in `Contract`, every boolean method and DTO property of the public API starts with `is`, `has`, `can` or `should`.

Fixed with this review: three comments that cited documents a reader of this repository cannot open (two migration headers and one CHANGELOG entry).

Review by: the next major release, the only place a public rename can land.

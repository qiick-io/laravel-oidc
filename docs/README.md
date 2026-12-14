# Docs

`qiick/laravel-oidc` is an OpenID Connect client for Laravel apps: PKCE,
`id_token` validation, logout and role mapping. It works with any standard
identity provider (Keycloak, Zitadel, Authentik, Microsoft Entra ID, Google
Workspace or Signaculum) and is the shared SSO login of the qiick apps.

## Tutorials

- [Installation and quick start](../README.md) — install the package, configure
  an identity provider and enable SSO.

## How-to guides

- [Migration](MIGRATION.md) — move from an existing OIDC client to this package.
- [Security checklist](security-checklist.md) — harden an SSO deployment.
- [Stored formats](stored-formats.md) — the package's persisted token and
  grant formats.

## Reference

- [Public API](public-api.md) — the `@api` surface and the deprecation policy.
- [Dependencies](dependencies.md) — the `composer.json` require tree.
- [Cryptography](cryptography.md) — the algorithm policy, key rotation and stored formats.

## Explanation

- [Design decisions](decisions/) — dated decisions about scope and the 1.0 gaps.
- [Conformance](conformance/) — fleet conformance checks the package meets.

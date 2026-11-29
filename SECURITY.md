# Security Policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| The latest `1.0.0` pre-release (now `1.0.0-beta.9`) | Yes. |
| Older pre-releases / untagged `develop` | No: upgrade to the latest pre-release. |

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub's private vulnerability reporting: <https://github.com/qiick-io/laravel-oidc/security/advisories/new> ("Report a vulnerability" on the [Security tab](https://github.com/qiick-io/laravel-oidc/security)). We aim to acknowledge reports within 72 hours.

This package is an authentication boundary. Reports about token validation (`id_token`, `logout_token`), `state`, `nonce`, PKCE, open redirects, account linking, role mapping or SSRF through discovery are treated as critical.

Fixed vulnerabilities are published as [GitHub security advisories](https://github.com/qiick-io/laravel-oidc/security/advisories).

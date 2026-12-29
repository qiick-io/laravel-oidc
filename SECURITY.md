# Security Policy

## Supported versions

| Version | Security fixes | Supported until |
| --- | --- | --- |
| `1.x` (from `1.0.0`) | Yes, as a patch release | 6 months after the next major version ships |
| The latest `1.0.0` pre-release | Fixed in the next pre-release (not a supported line) | none |
| Older pre-releases, untagged `develop` | No: upgrade to the latest pre-release | ended |

<!-- When a new major ships, add a row for the previous one with "Yes, security fixes only" and its end date (YYYY-MM-DD). -->

One major line supports several Laravel versions for as long as that is easy: today Laravel 12 and 13. Laravel 14 is added in a minor release when it ships. When keeping the oldest Laravel version becomes a burden, a new major version requires a newer one. There are never two full lines.

The current major version gets every fix. When the next one ships, the previous major version gets security fixes only, for 6 months and never past the end of [security support](https://laravel.com/docs/releases#support-policy) of the newest Laravel version it supports. The table then gives that end as a calendar date, which is never moved to an earlier day.

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub's private vulnerability reporting: <https://github.com/qiick-io/laravel-oidc/security/advisories/new> ("Report a vulnerability" on the [Security tab](https://github.com/qiick-io/laravel-oidc/security)). We aim to acknowledge reports within 72 hours.

This package is an authentication boundary. Reports about token validation (`id_token`, `logout_token`), `state`, `nonce`, PKCE, open redirects, account linking, role mapping or SSRF through discovery are treated as critical.

## Security updates

A fix ships free of charge as a separate security release: a patch on every supported line, never bundled with new features, with a `Security` entry in the CHANGELOG. Every fix is published in a [GitHub security advisory](https://github.com/qiick-io/laravel-oidc/security/advisories) with a CVE ID, requested from GitHub before the advisory is published, so the GitHub Advisory Database, Dependabot and `composer audit` tell operators. Watch this repository's releases and security advisories to hear of a fix the day it ships. A finding that spans several qiick repositories is coordinated in each one's advisory; the CVE counting rules decide the IDs (one per vulnerability, so a flaw in a shared package keeps one CVE that lists every affected package).

Every release attaches a CycloneDX SBOM and a source archive with build provenance, verifiable with `gh attestation verify`.

## Release integrity

Release tags are signed by the maintainer and show as **Verified** on GitHub; a release whose tag is not Verified is not ours.

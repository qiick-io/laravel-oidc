# Security Policy

## Supported versions

| Version | Security fixes | Supported until |
| --- | --- | --- |
| `1.x` (from `1.0.0`) | Yes, as a patch release | Set at the `1.0.0` release |
| The latest `1.0.0` pre-release (now `1.0.0-beta.9`) | Fixed in the next pre-release (not a supported line) | none |
| Older pre-releases, untagged `develop` | No: upgrade to the latest pre-release | ended |

The end date of a major line is set when it ships and never shortened (Cyber Resilience Act Art. 13(8)). There is no stable release yet: the `1.x` date is written here in the release that ships `1.0.0`.

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub's private vulnerability reporting: <https://github.com/qiick-io/laravel-oidc/security/advisories/new> ("Report a vulnerability" on the [Security tab](https://github.com/qiick-io/laravel-oidc/security)). We aim to acknowledge reports within 72 hours.

This package is an authentication boundary. Reports about token validation (`id_token`, `logout_token`), `state`, `nonce`, PKCE, open redirects, account linking, role mapping or SSRF through discovery are treated as critical.

## Security updates

A fix ships free of charge as a separate security release: a patch on every supported line, never bundled with new features, with a `Security` entry in the CHANGELOG. Every fix is published in a [GitHub security advisory](https://github.com/qiick-io/laravel-oidc/security/advisories) with a CVE ID, requested from GitHub before the advisory is published, so the GitHub Advisory Database, Dependabot and `composer audit` tell operators. Watch this repository's releases and security advisories to hear of a fix the day it ships. A finding that spans several qiick repositories is coordinated in each one's advisory; the CVE counting rules decide the IDs (one per vulnerability, so a flaw in a shared package keeps one CVE that lists every affected package).

Every release attaches a CycloneDX SBOM and a source archive with build provenance, verifiable with `gh attestation verify`.

## Release integrity

Release tags are signed by the maintainer and show as **Verified** on GitHub; a release whose tag is not Verified is not ours.

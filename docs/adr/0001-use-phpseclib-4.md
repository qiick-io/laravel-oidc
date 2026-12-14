# Use phpseclib 4 for PS256

Date: 2026-12-14

Pull request: [#206](https://github.com/qiick-io/laravel-oidc/pull/206)

## Context

OIDC 1.0.0-rc.1 requires phpseclib 3, while Passport 13.12.0
requires phpseclib 4. An application pinned to Passport 13.12.0 cannot
install that OIDC release. Packagist also reports advisories affecting
phpseclib 3.0.58. Passport 13.13.0 accepts either major.

## Decision

Require phpseclib `^4.0.4`, the first 4.x release outside the affected
ranges, and firebase/php-jwt `^7.3.0`, the first release that uses the
phpseclib 4 namespace for PS256. Keep JWK parsing in firebase/php-jwt and
the 32-byte PS256 salt requirement from RFC 7518 §3.5.

## Alternatives considered

phpseclib 3.0.59 fixes the advisories on 3.x, but a 3.x-only constraint
would still exclude Passport 13.12.0. Supporting both majors would
require separate salt-discovery handling and verification coverage.
The supported Laravel versions can both use phpseclib 4.

## Consequences

Applications with direct phpseclib 3 dependencies must update their
constraints and migrate their own usage to the 4.x API. OIDC continues to
consume the same JWKs and tokens and requires no data migration.

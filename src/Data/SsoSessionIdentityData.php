<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

/**
 * The account and timestamps of a completed SSO login, for the host's
 * identity matching and freshness checks.
 *
 * @api
 */
final readonly class SsoSessionIdentityData
{
    /**
     * @param  int  $authenticatedAt  the Unix timestamp recorded for the callback, preserved through an app second factor
     * @param  ?int  $authTime  the validated provider `auth_time` in Unix seconds, when available
     */
    public function __construct(
        public string $issuer,
        public string $subject,
        public int $authenticatedAt,
        public ?int $authTime,
    ) {}
}

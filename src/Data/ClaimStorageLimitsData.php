<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

/**
 * Character limits for claims written to the package and default host schema.
 *
 * @internal Not part of the public API (docs/public-api.md).
 */
final readonly class ClaimStorageLimitsData
{
    /** Bound link-time snapshots while preserving the original profile claims for the host app. */
    public const int DISPLAY_SNAPSHOT = 1024;

    /** The default Laravel users migration declares name as VARCHAR(255). */
    public const int DEFAULT_USER_NAME = 255;

    /** The entire authentication context identifier must fit last_acr. */
    public const int AUTHENTICATION_CONTEXT = 255;
}

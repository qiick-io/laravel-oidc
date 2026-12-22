<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Exceptions\InvalidTokenException;

/**
 * Protects identifier comparisons across PHP, database drivers and collations.
 *
 * @internal Not part of the public API (docs/public-api.md).
 */
final class IdentityIdentifierService
{
    /** OIDC Core 2 bounds the subject to 255 ASCII characters. */
    public static function isSubjectTooLong(string $subject): bool
    {
        $maximumSubjectBytes = 255;

        return strlen($subject) > $maximumSubjectBytes;
    }

    /** A control character or invalid UTF-8 makes an identifier unsafe to bind. */
    public static function hasInvalidCharacters(string $identifier): bool
    {
        return preg_match('/\p{Cc}/u', $identifier) !== 0;
    }

    /**
     * OIDC Core 2 identifies users by issuer and subject. The verified email
     * in Core 5.1 can also come from UserInfo for a first login.
     *
     * @throws InvalidTokenException before these claims can reach a lookup
     */
    public static function assertSafeLinkingClaims(AuthenticatedIdentityData $identity): void
    {
        foreach ([$identity->issuer, $identity->subject, $identity->sessionId, $identity->claim('email'), $identity->claim('email_verified')] as $value) {
            if (is_string($value) && self::hasInvalidCharacters($value)) {
                throw new InvalidTokenException('An OIDC account-linking claim contains invalid characters.');
            }
        }
    }
}

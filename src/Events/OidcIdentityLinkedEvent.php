<?php

declare(strict_types=1);

namespace Qiick\Oidc\Events;

/**
 * An SSO identity was linked to an existing local user by verified email
 * (auto-link). Worth an entry in the app's activity log.
 */
final readonly class OidcIdentityLinkedEvent
{
    public function __construct(public string $identityPublicId) {}
}

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Events;

/**
 * A user signed in through SSO; the session is regenerated and holds the
 * identity. The public identity ID lets activity listeners look up the link.
 */
final readonly class OidcLoginSucceededEvent
{
    public function __construct(public string $identityPublicId) {}
}

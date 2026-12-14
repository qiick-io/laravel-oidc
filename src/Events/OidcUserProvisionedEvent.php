<?php

declare(strict_types=1);

namespace Qiick\Oidc\Events;

/**
 * A local user was created on the first SSO login (JIT provisioning).
 */
final readonly class OidcUserProvisionedEvent
{
    public function __construct(public string $identityPublicId) {}
}

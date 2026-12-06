<?php

declare(strict_types=1);

namespace Qiick\Oidc\Events;

/**
 * The IdP logged a user out through back-channel or front-channel logout, and
 * the revocation is stored. Products listen to it to
 * write their activity log without a package table.
 *
 * `channel` is `backchannel` or `frontchannel`. When the logout names a sid,
 * `sessionIdHash` is its versioned `v1:sha256:<hex>` digest for log correlation.
 */
final readonly class OidcLogoutReceivedEvent
{
    public function __construct(
        public string $channel,
        public string $issuer,
        public ?string $subject,
        public ?string $sessionIdHash,
    ) {}
}

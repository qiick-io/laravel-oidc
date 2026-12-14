<?php

declare(strict_types=1);

namespace Qiick\Oidc\Listeners;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;

/**
 * Turns Fortify's `ValidTwoFactorAuthenticationCodeProvided` event, which
 * Fortify fires right before the Auth::login() that ends its two-factor
 * challenge (a valid code or recovery code), into the proof that SSO-only
 * mode needs to complete a parked SSO login.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class RecordFortifySecondFactorListener
{
    public const string FORTIFY_EVENT = 'Laravel\Fortify\Events\ValidTwoFactorAuthenticationCodeProvided';

    public function __construct(
        private SsoLoginAuthorizationService $authorizations,
        private string $fortifyGuard,
    ) {}

    /**
     * @param  object{user: Authenticatable}  $event
     */
    public function handle(object $event): void
    {
        $this->authorizations->recordSecondFactor($this->fortifyGuard, $event->user);
    }
}

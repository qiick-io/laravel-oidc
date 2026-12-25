<?php

declare(strict_types=1);

namespace Qiick\Oidc\Listeners;

use Illuminate\Auth\Events\Validated;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Validation\ValidationException;
use Qiick\Oidc\Services\LocalLoginUserProviderService;
use Qiick\Oidc\Services\SsoOnlyModeService;

/**
 * Refuses a password login in SSO-only mode for everyone but break-glass
 * accounts, before the session is touched and before a second factor.
 *
 * The answer must be the one a wrong password gets. Otherwise someone could try
 * leaked passwords here and learn which ones are right, without signing in.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class EnforceSsoOnlyListener
{
    /** Fortify's class. Only its name is needed, so the package does not require laravel/fortify. */
    public const string FORTIFY_PASSWORD_CHECK = 'Laravel\Fortify\Actions\RedirectIfTwoFactorAuthenticatable';

    public function __construct(
        private SsoOnlyModeService $ssoOnlyMode,
        private AuthFactory $auth,
    ) {}

    /**
     * Makes the guard's next password check fail for a user who may not sign in locally.
     */
    public function guardPasswordCheck(mixed $guardName): void
    {
        if (! $this->ssoOnlyMode->isActive()) {
            return;
        }

        $guard = $this->auth->guard(is_string($guardName) ? $guardName : null);

        if (! $guard instanceof SessionGuard || $guard->getProvider() instanceof LocalLoginUserProviderService) {
            return;
        }

        $userProvider = $guard->getProvider();
        $guard->setProvider(new LocalLoginUserProviderService(
            $userProvider,
            $this->ssoOnlyMode,
            static fn () => $guard->setProvider($userProvider),
        ));
    }

    /**
     * For a guard that guardPasswordCheck() cannot cover, such as an app's own class.
     *
     * @throws ValidationException
     */
    public function handle(Validated $event): void
    {
        if (! $this->ssoOnlyMode->canUseLocalLogin($event->user)) {
            throw ValidationException::withMessages(['email' => __('auth.failed')]);
        }
    }
}

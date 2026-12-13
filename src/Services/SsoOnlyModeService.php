<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Contracts\BreakGlassPolicyContract;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\LoginOptionsData;
use Throwable;

/**
 * SSO-only mode ({@see SsoSettingsContract::isSsoOnlyEnabled()}): the login page shows only the
 * SSO button and local logins are refused, except for break-glass accounts.
 *
 * The mode is active only while SSO itself is configured, so turning SSO off
 * (or a missing issuer) can never lock everyone out.
 *
 * Enforcement fails closed: every session-guard login that is not the
 * package's own SSO login is signed out again (PromotePendingIdentityListener),
 * whatever callback started it, and Auth::attempt() is refused even earlier,
 * before a second factor (EnforceSsoOnlyListener). Apps may call
 * canUseLocalLogin() in their own callbacks to refuse earlier too.
 */
final readonly class SsoOnlyModeService
{
    public function __construct(
        private ProviderConfigurationRepositoryContract $configurationRepository,
        private BreakGlassPolicyContract $breakGlassPolicy,
        private bool $isOnlyModeConfigured,
        private ?string $buttonLabel,
        private string $breakGlassQueryParameter,
    ) {}

    public function isActive(): bool
    {
        if (! $this->isOnlyModeConfigured) {
            return false;
        }

        try {
            return $this->configurationRepository->isEnabled();
        } catch (Throwable) {
            // A settings outage must not reopen local sign-in on a deployment that requires SSO.
            return true;
        }
    }

    /**
     * Whether this user may sign in with a local factor (password, passkey).
     */
    public function canUseLocalLogin(Authenticatable $user): bool
    {
        return ! $this->isActive() || $this->breakGlassPolicy->isBreakGlassAccount($user);
    }

    public function loginOptions(Request $request): LoginOptionsData
    {
        try {
            $isSsoAvailable = $this->configurationRepository->isEnabled();
        } catch (Throwable) {
            // The login page still renders during a settings outage; SSO login is refused anyway.
            $isSsoAvailable = false;
        }

        $isSsoOnly = $this->isActive();

        return new LoginOptionsData(
            isSsoAvailable: $isSsoAvailable,
            isSsoOnly: $isSsoOnly,
            isPasswordLoginVisible: ! $isSsoOnly || $request->boolean($this->breakGlassQueryParameter),
            buttonLabel: $this->buttonLabel ?? __('Sign in with SSO'),
            redirectUrl: $isSsoAvailable && Route::has('oidc.redirect') ? route('oidc.redirect') : null,
        );
    }
}

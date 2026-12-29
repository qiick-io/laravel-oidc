<?php

declare(strict_types=1);

namespace Qiick\Oidc\Listeners;

use Illuminate\Auth\Events\Login;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;
use Qiick\Oidc\Services\SsoOnlyModeService;
use Throwable;

/**
 * Runs on every session-guard login, whatever started it: Auth::attempt(),
 * Fortify's authenticateUsing() callback, its two-factor challenge, a passkey,
 * Auth::login(), a remember-me cookie or the package's own SSO callback.
 *
 * 1. Completes an SSO login that went through the app's second factor: the
 *    identity parked for this guard and user becomes the session identity, so
 *    logout and back-channel logout cover the session.
 * 2. Enforces SSO-only mode where no app callback can bypass it. A login
 *    passes only as the callback's own login, as the completion of a parked
 *    SSO login with request-local proof of the second factor
 *    (SsoLoginAuthorizationService), or for a break-glass account. Anything
 *    else, including an error while deciding, is rolled back and refused:
 *    fail closed, with no app wiring.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class PromotePendingIdentityListener
{
    public function __construct(
        private Request $request,
        private IdentitySessionService $identitySession,
        private SsoLoginAuthorizationService $authorizations,
        private Container $container,
        private AuthFactory $auth,
    ) {}

    /**
     * @throws ValidationException when SSO-only mode refuses the login
     * @throws Throwable any error while deciding, after the login was rolled back
     */
    public function handle(Login $event): void
    {
        $this->authorizations->forgetPendingSsoIdentityPromotion($event->guard);

        try {
            if ($this->isAllowed($event)) {
                return;
            }
        } catch (Throwable $exception) {
            $this->rollBack($event);

            throw $exception;
        }

        $isRememberCookieLogin = $this->rollBack($event);

        // A remember-me cookie logs in from inside Auth::user(): the rollback
        // already makes it return a guest, and an exception would break the page.
        if ($isRememberCookieLogin) {
            return;
        }

        // The message of a wrong password: an app callback may have checked the password before this login.
        throw ValidationException::withMessages(['email' => __('auth.failed')]);
    }

    /**
     * Promotes the parked identity only for a login that is allowed: the
     * session identity is shared by every session guard, so a refused login
     * on one guard must not replace another guard's SSO identity.
     */
    private function isAllowed(Login $event): bool
    {
        if ($this->authorizations->pullCallbackLogin($event->guard, $event->user)) {
            return true;
        }

        $hasPassedSecondFactor = $this->authorizations->pullSecondFactor($event->guard, $event->user);
        $pendingIdentity = $this->pullPending($event);

        if ($hasPassedSecondFactor && $pendingIdentity instanceof IdentitySessionData) {
            $this->promote($event, $pendingIdentity);

            return true;
        }

        // Resolved here, inside the rollback boundary: the SSO-only service
        // builds the app's configuration repository and break-glass policy,
        // and a binding that throws must not leave the login in place.
        if (! $this->container->make(SsoOnlyModeService::class)->canUseLocalLogin($event->user)) {
            return false;
        }

        // An allowed local login still completes a parked SSO identity of the
        // same user, for logout coverage; a refused one writes nothing.
        if ($pendingIdentity !== null) {
            $this->promote($event, $pendingIdentity);
        }

        return true;
    }

    private function promote(Login $event, IdentitySessionData|false $pendingIdentity): void
    {
        $this->identitySession->promote($this->request->session(), $pendingIdentity);

        if ($pendingIdentity !== false) {
            $this->authorizations->recordPendingSsoIdentityPromotion($event->guard, $event->user);
        }
    }

    private function pullPending(Login $event): IdentitySessionData|false|null
    {
        $userId = $event->user->getAuthIdentifier();

        if (! $this->request->hasSession() || (! is_int($userId) && ! is_string($userId))) {
            return null;
        }

        return $this->identitySession->pullPending($this->request->session(), $userId, $event->guard);
    }

    /**
     * Undoes what the guard did before Login fired, for the refused user
     * only: Laravel has already written the user id to the session and may
     * have queued a remember cookie. logout() is not used: it acts on the
     * guard's current user, which during a user switch is the previous one.
     *
     * @return bool whether this was a remember-me cookie login
     */
    private function rollBack(Login $event): bool
    {
        /** @var StatefulGuard $guard Login is fired only by a guard that signs users in. */
        $guard = $this->auth->guard($event->guard);

        if (! $guard instanceof SessionGuard) {
            $guard->logout();

            return false;
        }

        $isRememberCookieLogin = $guard->viaRemember() && $guard->getUser() === $event->user;
        // Only this guard's key: the SSO identity in the shared session may belong to another guard's login.
        $guard->getSession()->remove($guard->getName());
        $guard->getCookieJar()->queue($guard->getCookieJar()->forget($guard->getRecallerName()));
        $guard->forgetUser();

        // Rotating the token voids any remember cookie of the refused user.
        if (! empty($event->user->getRememberToken())) {
            $guard->getProvider()->updateRememberToken($event->user, Str::uuid()->toString());
        }

        return $isRememberCookieLogin;
    }
}

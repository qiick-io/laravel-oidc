<?php

declare(strict_types=1);

namespace Qiick\Oidc\Http\Middleware;

use Closure;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\SessionRevocationService;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Ends a local session whose IdP session was closed by an OIDC logout, and
 * every SSO session once SSO is off: the logout endpoint then answers 404, so
 * the IdP could no longer end it.
 *
 * The package pushes it onto the `web` group. It does nothing for local
 * logins (no SSO identity in the session). When the session was revoked it
 * logs the user out of the default guard (which also cycles the remember
 * token), invalidates the session and lets the request continue as a guest,
 * so the app's own `auth` middleware decides where to send the user.
 *
 * Apps add it to any other route group that uses session authentication.
 * Place it after session startup and before authentication.
 *
 * @api
 */
final readonly class EnsureOidcSessionIsActiveMiddleware
{
    public function __construct(
        private AuthFactory $auth,
        private IdentitySessionService $identitySession,
        private Container $container,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $session = $request->session();
        $hasStoredIdentity = $session->has(IdentitySessionService::SESSION_KEY);
        $identity = $this->identitySession->current($session);

        // The revocation service is built only for an SSO session, so a wrong cache or session
        // setting cannot break the pages of everyone else.
        //
        // Fail closed: a stored payload that cannot be read (unknown
        // format_version, corrupt shape) ends the session the same way a
        // revocation does, so the login never silently loses BCL coverage.
        if ($hasStoredIdentity && ($identity === null || ! $this->isSsoEnabledOrUnreadable() || $this->container->make(SessionRevocationService::class)->isRevoked($identity))) {
            $guard = $this->auth->guard();

            if ($guard instanceof StatefulGuard) {
                $guard->logout();
            }

            $session->invalidate();
            $session->regenerateToken();
        }

        return $next($request);
    }

    /** A settings outage is not a decision to turn SSO off (see SsoSettingsContract), so it signs nobody out. */
    private function isSsoEnabledOrUnreadable(): bool
    {
        try {
            return $this->container->make(ProviderConfigurationRepositoryContract::class)->isEnabled();
        } catch (Throwable) {
            return true;
        }
    }
}

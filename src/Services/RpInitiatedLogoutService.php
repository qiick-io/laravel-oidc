<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Firebase\JWT\JWT;
use Illuminate\Contracts\Cookie\QueueingFactory;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Symfony\Component\HttpFoundation\Cookie;
use Throwable;

/**
 * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): after the app
 * ends its own session, the browser is sent to the IdP's
 * `end_session_endpoint`, so the IdP session ends too and the next SSO login
 * asks for credentials again.
 *
 * Read the URL before invalidating the session, because it needs the stored
 * id_token:
 *
 *     $endSessionUrl = $logout->endSessionUrl($request->session());
 *     Auth::logout(); $request->session()->invalidate();
 *     return $endSessionUrl !== null ? redirect()->away($endSessionUrl) : redirect('/');
 *
 * When the IdP returns to the package route `oidc.logged-out` (the default
 * post-logout URI), the request carries a random `state` (RP-Initiated Logout
 * 1.0 §2) that the route checks before redirecting. The
 * app invalidates its session right after this call, so the state lives in a
 * short-lived cookie instead: host-bound (`__Host-`) on https, scoped to the
 * package routes on plain http.
 */
final readonly class RpInitiatedLogoutService
{
    public const string STATE_COOKIE = 'oidc_logout_state';

    /** The state cookie's name on https, bound to the host (RFC 6265bis §4.1.3.2, ASVS 5.0 3.3.3). */
    public const string HOST_STATE_COOKIE = '__Host-oidc_logout_state';

    public function __construct(
        private ProviderConfigurationRepositoryContract $configurationRepository,
        private DiscoveryService $discovery,
        private IdentitySessionService $identitySession,
        private QueueingFactory $cookies,
    ) {}

    /**
     * The IdP logout URL for the current session, or null when the session
     * did not come from an SSO login, SSO is off, the issuer changed since
     * the login, or the IdP has no end_session_endpoint. A discovery failure or
     * provider settings that cannot be read also return null, so the app can
     * still clear the local session.
     */
    public function endSessionUrl(Session $session): ?string
    {
        $identity = $this->identitySession->current($session);

        if ($identity === null || ! $this->isEnabledOrUnreadable()) {
            return null;
        }

        try {
            $configuration = $this->configurationRepository->configuration();
        } catch (Throwable) {
            return null;
        }

        if ($identity->issuer !== $configuration->issuer) {
            return null;
        }

        try {
            $endSessionEndpoint = $this->discovery->discover($configuration)->endSessionEndpoint;
        } catch (IdentityProviderRequestException) {
            return null;
        }

        if ($endSessionEndpoint === null) {
            return null;
        }

        $postLogoutRedirectUri = $configuration->postLogoutRedirectUri;

        // An app repository can pass any string, and `oidc:check` cannot see a value set later. The IdP
        // then ends its session without a way back, which is better than a target the app never meant.
        if ($postLogoutRedirectUri !== null && ! LandingPathService::isWebAddress($postLogoutRedirectUri)) {
            Log::warning('The OIDC post-logout redirect URI is not an absolute http or https URL; the logout request leaves it out.');
            $postLogoutRedirectUri = null;
        }

        // http_build_query() leaves out null values, such as a state the app's own URI does not get.
        $parameters = [
            'id_token_hint' => $identity->idToken(),
            'client_id' => $configuration->clientId,
            'post_logout_redirect_uri' => $postLogoutRedirectUri,
            'state' => $this->stateFor($postLogoutRedirectUri),
        ];

        $separator = str_contains($endSessionEndpoint, '?') ? '&' : '?';

        return $endSessionEndpoint.$separator.http_build_query($parameters, arg_separator: '&', encoding_type: PHP_QUERY_RFC3986);
    }

    /**
     * Whether the post-logout return carries the state this browser was given,
     * within its ten minutes. Always forgets the cookie: a state is used once.
     */
    public function hasMatchingReturnState(Request $request): bool
    {
        $storedState = $request->cookie($this->stateCookie(null)->getName());
        $returnedState = $request->query('state');
        $this->cookies->queue($this->stateCookie(null));

        if (! is_string($storedState) || ! is_string($returnedState) || substr_count($storedState, '.') !== 1) {
            return false;
        }

        [$expiresAt, $state] = explode('.', $storedState);

        return (int) $expiresAt >= Date::now()->getTimestamp() && hash_equals($state, $returnedState);
    }

    /**
     * A fresh 256-bit state when the IdP returns to the package route, kept
     * for ten minutes in the state cookie. Null for an app's own post-logout
     * URI, which the package cannot check.
     */
    private function stateFor(?string $postLogoutRedirectUri): ?string
    {
        if ($postLogoutRedirectUri === null || ! Route::has('oidc.logged-out') || $postLogoutRedirectUri !== route('oidc.logged-out')) {
            return null;
        }

        $state = JWT::urlsafeB64Encode(random_bytes(32));
        $expiresAt = Date::now()->addMinutes(10)->getTimestamp();

        $this->cookies->queue($this->stateCookie("{$expiresAt}.{$state}", $expiresAt));

        return $state;
    }

    /**
     * The state cookie, or with a null value the expired one that deletes it
     * (same name, path and flags, or the browser keeps the original).
     *
     * HttpOnly and SameSite=Lax, which the IdP's top-level redirect back still
     * carries. Never a Domain, even when `session.domain` is set (which
     * CookieJar::make() would apply), so sibling subdomains cannot read it.
     * On an https return route it is `__Host-` prefixed, Secure and on `/`
     * (RFC 6265bis §4.1.3.2, ASVS 5.0 3.3.3), so a sibling cannot plant one
     * either, and even a sub-path install is covered. On plain http, where
     * that prefix is refused, it stays on the directory of the return route
     * as the browser sees it (`APP_URL=http://host/app` still gets it back);
     * there a sibling can still set a competing parent-domain cookie of the
     * same name (RFC 6265 §8.6), which at worst fails the state check.
     *
     * Only reached while the return route is registered: without it no state
     * is sent and the return route never runs.
     */
    private function stateCookie(?string $value, int $expiresAt = 1): Cookie
    {
        $returnUri = route('oidc.logged-out');
        $isHttps = str_starts_with($returnUri, 'https://');

        return new Cookie(
            name: $isHttps ? self::HOST_STATE_COOKIE : self::STATE_COOKIE,
            value: $value,
            expire: $expiresAt,
            path: $isHttps ? '/' : dirname(parse_url($returnUri, PHP_URL_PATH) ?: '/'),
            domain: null,
            secure: $isHttps,
            httpOnly: true,
            raw: false,
            sameSite: Cookie::SAMESITE_LAX,
        );
    }

    /** A settings outage still ends the SSO session at the IdP: see SsoSettingsContract. */
    private function isEnabledOrUnreadable(): bool
    {
        try {
            return $this->configurationRepository->isEnabled();
        } catch (Throwable) {
            return true;
        }
    }
}

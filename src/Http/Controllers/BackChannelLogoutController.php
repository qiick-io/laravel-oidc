<?php

declare(strict_types=1);

namespace Qiick\Oidc\Http\Controllers;

use Illuminate\Config\Repository;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\RateLimiter;
use PDOException;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\OidcException;
use Qiick\Oidc\Services\BackChannelLogoutService;
use Throwable;

/**
 * `POST {prefix}/backchannel-logout`, called by the IdP server, never by a
 * browser. Responses follow Back-Channel Logout 1.0, 2.8: 200 on success,
 * 400 with an OAuth error when the request is invalid or the logout failed (also when
 * the IdP or the database is unavailable), or 429 above the rejection budget.
 */
final class BackChannelLogoutController
{
    private const int REJECTION_WINDOW_SECONDS = 60;

    /** The identifier in the RateLimit fields; never the sender's IP or its hash (draft-ietf-httpapi-ratelimit-headers-12 §10). */
    private const string RATE_LIMIT_POLICY = 'oidc-backchannel-logout';

    public function __invoke(
        Request $request,
        ProviderConfigurationRepositoryContract $configurationRepository,
        BackChannelLogoutService $backChannelLogout,
        Repository $config,
    ): Response|JsonResponse {
        try {
            $isEnabled = $configurationRepository->isEnabled();
        } catch (Throwable) {
            // A settings outage must not drop a logout for sessions that are already issued.
            $isEnabled = true;
        }

        abort_unless($isEnabled, 404);

        // BCL §2.5: a form parameter in the body. In a query string the token would end up in access logs.
        $logoutToken = $request->post('logout_token');

        try {
            if (! is_string($logoutToken) || $logoutToken === '') {
                return $this->error($request, $config, 'Missing logout_token.');
            }

            // Over-budget requests use cached discovery. The JWKS cooldown still permits a refresh
            // so that a signed logout from the same address can pass after the provider rotates keys.
            $backChannelLogout->handle($logoutToken, canRequestProvider: ! $this->hasReachedRejectionLimit($request, $config));
        } catch (PDOException $exception) {
            // The message can hold the subject and SID bindings. Not counted as a rejection: the token
            // may be valid, and the rate limiter may use the same database.
            logger()->error('OIDC back-channel logout could not be stored.', ['exception' => $exception::class, 'code' => $exception->getCode()]);

            return $this->badRequest('The logout could not be stored.');
        } catch (InvalidTokenException $exception) {
            return $this->error($request, $config, $exception->getMessage(), $exception->getMessage());
        } catch (OidcException $exception) {
            // The message can name an internal host (oidc.http.server_origin): for the log only.
            return $this->error($request, $config, 'The logout_token could not be checked.', $exception->getMessage());
        }

        return new Response('', 200, ['Cache-Control' => 'no-store']);
    }

    /** Count rejections only, so an IdP can still deliver every valid logout in a burst. */
    private function error(Request $request, Repository $config, string $description, ?string $logMessage = null): JsonResponse
    {
        $limit = $this->rejectionLimit($config);
        $limiterKey = $this->limiterKey($request);

        try {
            $retryAfter = $limit !== null && RateLimiter::increment($limiterKey, self::REJECTION_WINDOW_SECONDS) > $limit
                ? RateLimiter::availableIn($limiterKey)
                : null;
        } catch (Throwable $exception) {
            // The counter may share a busy database with the app (SQLite). The request is refused either way.
            logger()->warning('OIDC back-channel logout rejection could not be counted.', ['exception' => $exception::class]);
            $retryAfter = null;
        }

        if ($limit !== null && $retryAfter !== null) {

            // Draft §2, §3 and §5: the rejection budget is exhausted, so `a` is 0 and `w` equals Retry-After.
            return new JsonResponse(
                ['error' => 'too_many_requests'],
                429,
                [
                    'Cache-Control' => 'no-store',
                    'Retry-After' => sprintf('%d', $retryAfter),
                    'RateLimit-Policy' => sprintf('"%s";q=%d;w=%d', self::RATE_LIMIT_POLICY, $limit, self::REJECTION_WINDOW_SECONDS),
                    'RateLimit' => sprintf('"%s";a=0;w=%d', self::RATE_LIMIT_POLICY, $retryAfter),
                ],
            );
        }

        if ($logMessage !== null) {
            logger()->warning('OIDC back-channel logout refused: '.$logMessage);
        }

        return $this->badRequest($description);
    }

    private function hasReachedRejectionLimit(Request $request, Repository $config): bool
    {
        $limit = $this->rejectionLimit($config);

        try {
            // False before the first rejection of a window, also with a limit of 0: there is no counter yet.
            return $limit !== null && RateLimiter::tooManyAttempts($this->limiterKey($request), $limit);
        } catch (Throwable) {
            // A cache outage must not drop a valid logout.
            return false;
        }
    }

    private function rejectionLimit(Repository $config): ?int
    {
        $limit = $config->get('oidc.backchannel_logout.rejected_requests_per_minute');

        return is_int($limit) ? $limit : null;
    }

    private function limiterKey(Request $request): string
    {
        // v1 names SHA-256 over the IP; a short-lived counter, so a new version just starts a new window.
        return sprintf('oidc:v1:backchannel-logout:%s', hash('sha256', (string) $request->ip()));
    }

    private function badRequest(string $description): JsonResponse
    {
        return new JsonResponse(
            ['error' => 'invalid_request', 'error_description' => $description],
            400,
            ['Cache-Control' => 'no-store'],
        );
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use PDOException;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Exceptions\InvalidCallbackException;
use Qiick\Oidc\Services\FrontChannelLogoutService;

/**
 * `GET {prefix}/frontchannel-logout` for an IdP iframe (OIDC Front-Channel
 * Logout 1.0). Off unless {@see SsoSettingsContract::isFrontChannelLogoutEnabled()}: the IdP must be
 * registered with frontchannel_logout_session_required, so it sends `iss` and `sid`.
 *
 * No `web` middleware: the cross-site iframe does not send the session cookie
 * under SameSite=lax, and the endpoint only needs `iss` and `sid` from the
 * query string.
 */
final class FrontChannelLogoutController
{
    /**
     * qiick/laravel-http-basics' `SecurityHeaderBuilder::KEEP_RESPONSE_CSP_ATTRIBUTE`,
     * spelled out so this package does not depend on it.
     */
    private const string KEEP_RESPONSE_CSP_ATTRIBUTE = 'http_basics.keep_response_csp';

    public function __invoke(
        Request $request,
        ProviderConfigurationRepositoryContract $configurationRepository,
        SsoSettingsContract $settings,
        FrontChannelLogoutService $frontChannelLogout,
    ): Response {
        abort_unless(
            $configurationRepository->isEnabled() && $settings->isFrontChannelLogoutEnabled(),
            404,
        );

        try {
            $issuerOrigin = $frontChannelLogout->handle($request->query('iss'), $request->query('sid'));
        } catch (InvalidCallbackException $exception) {
            return $this->error(400, $exception->getMessage());
        } catch (PDOException $exception) {
            // The message repeats the SQL with its bindings, the issuer and the session ID among them.
            logger()->error('OIDC front-channel logout could not be stored.', ['exception' => $exception::class, 'code' => $exception->getCode()]);

            return $this->error(400, 'The logout could not be stored.');
        }

        // A strict CSP profile (laravel-http-basics) would otherwise replace this
        // policy with `frame-ancestors 'none'`, and the IdP's iframe would not render.
        $request->attributes->set(self::KEEP_RESPONSE_CSP_ATTRIBUTE, true);

        return new Response('', 200, [
            'Cache-Control' => 'no-store',
            'Content-Security-Policy' => 'frame-ancestors '.$issuerOrigin,
        ]);
    }

    private function error(int $status, string $description): Response
    {
        return new Response($description, $status, ['Cache-Control' => 'no-store']);
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use PDOException;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Exceptions\LoginRefusedException;
use Qiick\Oidc\Exceptions\OidcException;
use Qiick\Oidc\Services\AuthorizationCodeFlowService;
use Qiick\Oidc\Services\LandingPathService;
use Qiick\Oidc\Services\OidcLoginService;
use Symfony\Component\HttpFoundation\Response;

/**
 * `GET {prefix}/callback`: the redirect URI registered at the IdP.
 *
 * A failure always goes back to the login page with a message under the
 * `email` key, like Externa's SSO login today. Never back(): the referer is
 * the IdP, and back() would bounce between IdP and callback forever.
 */
final class OidcCallbackController
{
    public function __invoke(
        #[\SensitiveParameter] Request $request,
        ProviderConfigurationRepositoryContract $configurationRepository,
        AuthorizationCodeFlowService $authorizationCodeFlow,
        OidcLoginService $oidcLogin,
    ): Response {
        abort_unless($configurationRepository->isEnabled(), 404);

        try {
            $secondFactorChallenge = $oidcLogin->login($request, $authorizationCodeFlow->handleCallback($request));
        } catch (OidcException $exception) {
            return self::backToLogin($exception);
        } catch (PDOException $exception) {
            // The message repeats the SQL with its bindings: name, email, password hash, issuer and sub.
            logger()->error('OIDC login could not be stored.', ['exception' => $exception::class, 'code' => $exception->getCode()]);

            return self::redirectToLogin(__('SSO login failed. Try again or use email and password.'));
        }

        return $secondFactorChallenge ?? redirect()->intended(LandingPathService::fromConfig('oidc.home', '/'));
    }

    /**
     * Refusals carry a message for the user; protocol and IdP failures get a
     * generic one, and their technical message goes to the log only.
     */
    public static function backToLogin(OidcException $exception): RedirectResponse
    {
        if ($exception instanceof LoginRefusedException) {
            $message = __($exception->getMessage());
        } else {
            logger()->warning('OIDC login failed: '.$exception->getMessage(), ['exception' => $exception::class]);
            $message = __('SSO login failed. Try again or use email and password.');
        }

        return self::redirectToLogin($message);
    }

    private static function redirectToLogin(string $message): RedirectResponse
    {
        return redirect(LandingPathService::fromConfig('oidc.login_url', '/login'))->withErrors(['email' => $message]);
    }
}

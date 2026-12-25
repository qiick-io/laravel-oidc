<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Oidc\Exceptions\InvalidCallbackException;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;

/**
 * Asks a signed-in user to authenticate again at the IdP before a sensitive
 * action (step-up). For a component that creates and stores its own `state`,
 * nonce and PKCE verifier, such as qiick/laravel-access; a login uses
 * AuthorizationCodeFlowService, which owns those values itself.
 *
 * The package checks the protocol: response issuer, code exchange, signature,
 * `iss`, `aud`, times and nonce. It signs nobody in and writes nothing. The
 * caller must check the rest, before it accepts the action:
 * - `state` belongs to this browser and is used once;
 * - `issuer` and `subject` are linked to the signed-in user;
 * - `authTime()` is recent, and `amr()` or `acr()` is strong enough.
 */
final readonly class StepUpAuthenticationService
{
    public function __construct(
        private ProviderConfigurationRepositoryContract $configurationRepository,
        private DiscoveryService $discovery,
        private AuthorizationCodeExchangeService $codeExchange,
        private IdentitySessionService $identitySession,
    ) {}

    /**
     * The IdP URL to send the browser to. The IdP returns to the configured redirect URI, the same as for a login.
     *
     * @param  string  $issuer  the issuer the step-up was started for
     * @param  array<string, int|string>  $parameters  must hold `state`, `nonce`, `code_challenge` and
     *                                                 `code_challenge_method` (`S256`); `prompt`, `max_age` and
     *                                                 `acr_values` ask for a fresh or stronger login
     *
     * @throws InvalidArgumentException when a required parameter is missing
     * @throws OidcNotConfiguredException when SSO is off or uses another issuer
     * @throws IdentityProviderRequestException when discovery fails
     */
    public function authorizationUrl(string $issuer, #[\SensitiveParameter] array $parameters): string
    {
        foreach (['state', 'nonce', 'code_challenge'] as $requiredParameter) {
            if (! is_string($parameters[$requiredParameter] ?? null) || $parameters[$requiredParameter] === '') {
                throw new InvalidArgumentException("A step-up needs the parameter [{$requiredParameter}].");
            }
        }

        // RFC 7636 §4.3: without the method the IdP would read the challenge as `plain`.
        if (($parameters['code_challenge_method'] ?? null) !== 'S256') {
            throw new InvalidArgumentException('A step-up needs the parameter [code_challenge_method] with the value S256.');
        }

        $configuration = $this->configurationFor($issuer) ?? throw new OidcNotConfiguredException('The step-up was started for an issuer that is not the configured one.');

        return $this->codeExchange->authorizationUrl($configuration, $this->discovery->discover($configuration), $parameters);
    }

    /**
     * Exchanges the code of the IdP's answer and returns who authenticated.
     *
     * @param  Request  $request  the request on the redirect URI; its `iss` is checked (RFC 9207)
     * @param  string  $issuer  the issuer the step-up was started for
     * @param  string  $nonce  the nonce sent for this `state`
     *
     * @throws InvalidCallbackException when the authorization response cannot be accepted
     * @throws IdentityProviderRequestException when a request to the IdP fails
     * @throws InvalidTokenException when the id_token fails validation
     * @throws OidcNotConfiguredException when SSO is off
     */
    public function authenticate(
        #[\SensitiveParameter] Request $request,
        string $issuer,
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] string $codeVerifier,
        #[\SensitiveParameter] string $nonce,
    ): AuthenticatedIdentityData {
        $callbackStartedAt = Date::now()->getTimestamp();

        return $this->codeExchange->exchange(
            configuration: $this->configurationFor($issuer) ?? throw new InvalidCallbackException('The OIDC settings changed during the step-up. Start again.'),
            code: $code,
            responseIssuer: $request->query('iss'),
            codeVerifier: $codeVerifier,
            nonce: $nonce,
            callbackStartedAt: $callbackStartedAt,
        );
    }

    /**
     * Whether this session came from an SSO login, also one the app's second factor completed.
     * False for a local login, and for one the remember-me cookie restored.
     */
    public function isSsoSession(Session $session): bool
    {
        return $this->identitySession->current($session) !== null;
    }

    private function configurationFor(string $issuer): ?ProviderConfigurationData
    {
        $configuration = $this->configurationRepository->configuration();

        return $configuration->issuer === $issuer ? $configuration : null;
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\DiscoveryDocumentData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Enums\TokenEndpointAuthMethodEnum;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Oidc\Exceptions\InvalidCallbackException;
use Qiick\Oidc\Exceptions\InvalidTokenException;

/**
 * The part of the authorization code flow that a login and a step-up share:
 * the authorization URL, the code exchange with client authentication and
 * PKCE, the id_token checks and the userinfo claims. The caller owns `state`,
 * the nonce and the PKCE verifier, and decides how fresh and how strong the
 * authentication must be.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class AuthorizationCodeExchangeService
{
    public function __construct(
        private DiscoveryService $discovery,
        private IdentityProviderHttpService $identityProviderHttp,
        private IdTokenValidatorService $idTokenValidator,
        private UserinfoService $userinfo,
        private bool $shouldFetchUserinfo,
    ) {}

    /**
     * @param  array<string, int|string>  $parameters  the client's own parameters always win over these
     */
    public function authorizationUrl(ProviderConfigurationData $configuration, DiscoveryDocumentData $discovery, array $parameters): string
    {
        $parameters = [
            ...$parameters,
            'response_type' => 'code',
            'client_id' => $configuration->clientId,
            'redirect_uri' => $configuration->redirectUri,
            'scope' => implode(' ', $configuration->scopes),
        ];

        $separator = str_contains($discovery->authorizationEndpoint, '?') ? '&' : '?';

        return $discovery->authorizationEndpoint.$separator.http_build_query($parameters, arg_separator: '&', encoding_type: PHP_QUERY_RFC3986);
    }

    /**
     * @param  mixed  $code  the `code` of the authorization response, as received
     * @param  mixed  $responseIssuer  the `iss` of the authorization response, as received
     * @param  (Closure(array<array-key, mixed>): bool)|null  $acceptClaims  sees the id_token claims before userinfo is
     *                                                                       read; throws to refuse them, and answers
     *                                                                       whether the requested `acr` was met
     *
     * @throws InvalidCallbackException when the authorization response cannot be accepted
     * @throws IdentityProviderRequestException when a request to the IdP fails
     * @throws InvalidTokenException when the id_token fails validation
     */
    public function exchange(
        ProviderConfigurationData $configuration,
        #[\SensitiveParameter] mixed $code,
        mixed $responseIssuer,
        #[\SensitiveParameter] string $codeVerifier,
        #[\SensitiveParameter] string $nonce,
        int $callbackStartedAt,
        ?Closure $acceptClaims = null,
    ): AuthenticatedIdentityData {
        $discovery = $this->discovery->discover($configuration);
        $this->assertResponseIssuer($responseIssuer, $configuration->issuer, $discovery->isAuthorizationResponseIssuerSupported);

        if (! is_string($code) || $code === '') {
            throw new InvalidCallbackException('The authorization response has no code.');
        }

        $tokenResponse = $this->identityProviderHttp->postForm(
            $discovery->tokenEndpoint,
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $configuration->redirectUri,
                'code_verifier' => $codeVerifier,
                ...$this->clientAuthenticationForm($configuration),
            ],
            $this->clientAuthenticationHeaders($configuration),
        );

        $idToken = $tokenResponse['id_token'] ?? null;
        $accessToken = $tokenResponse['access_token'] ?? null;

        if (! is_string($idToken) || ! is_string($accessToken)) {
            throw new IdentityProviderRequestException('The token response has no id_token or access_token.');
        }

        // OIDC Core 3.1.3.3 requires the Bearer token type (case-insensitive).
        $tokenType = $tokenResponse['token_type'] ?? null;

        if (! is_string($tokenType) || strcasecmp($tokenType, 'Bearer') !== 0) {
            throw new IdentityProviderRequestException('The token response [token_type] must be Bearer.');
        }

        $claims = $this->idTokenValidator->validate($idToken, $discovery, $configuration, $nonce, $accessToken);
        $isRequestedAuthenticationContextMet = $acceptClaims === null || $acceptClaims($claims);
        $subject = $claims['sub'];
        $sessionId = $claims['sid'] ?? null;

        if ($this->shouldFetchUserinfo) {
            $userinfoClaims = array_diff_key($this->userinfo->fetch($discovery, $accessToken, $subject), array_flip($this->idTokenOnlyClaims()));
            // OIDC Core 5.1: email_verified describes the address from the
            // same source. Only identical addresses can share that evidence.
            $idTokenEmail = $claims['email'] ?? null;
            $userinfoEmail = $userinfoClaims['email'] ?? null;

            if (! array_key_exists('email', $claims)) {
                unset($claims['email_verified']);
            } elseif (! is_string($idTokenEmail) || $idTokenEmail !== $userinfoEmail) {
                unset($userinfoClaims['email_verified']);
            }

            $claims = [...$userinfoClaims, ...$claims];
        }

        $identity = new AuthenticatedIdentityData(
            issuer: $discovery->issuer,
            subject: $subject,
            claims: $claims,
            idToken: $idToken,
            accessToken: $accessToken,
            sessionId: is_string($sessionId) && $sessionId !== '' ? $sessionId : null,
            isRequestedAuthenticationContextMet: $isRequestedAuthenticationContextMet,
            callbackStartedAt: $callbackStartedAt,
        );

        IdentityIdentifierService::assertSafeLinkingClaims($identity);

        return $identity;
    }

    /**
     * Claims that only count when they come from the signed id_token. The
     * userinfo response is not signed, so these are dropped from it (an `amr`
     * there could otherwise fake MFA). `iss`, `aud`, `exp`, `iat` and `nonce`
     * are not listed: the validated id_token always has them, and its claims
     * win every conflict.
     *
     * @return list<string>
     */
    private function idTokenOnlyClaims(): array
    {
        return ['azp', 'nbf', 'sid', 'auth_time', 'amr', 'acr'];
    }

    /**
     * RFC 9207: when the IdP sends `iss` in the authorization response it must
     * be our issuer, and an IdP that advertises the parameter must send it.
     * This stops mix-up attacks between several IdPs.
     *
     * @throws InvalidCallbackException
     */
    private function assertResponseIssuer(mixed $responseIssuer, string $issuer, bool $isIssuerParameterRequired): void
    {
        if ($responseIssuer === null && ! $isIssuerParameterRequired) {
            return;
        }

        if ($responseIssuer !== $issuer) {
            throw new InvalidCallbackException('The authorization response [iss] does not match the issuer.');
        }
    }

    /**
     * @return array<string, string>
     */
    private function clientAuthenticationForm(ProviderConfigurationData $configuration): array
    {
        if ($configuration->isPublicClient()) {
            return ['client_id' => $configuration->clientId];
        }

        if ($configuration->tokenEndpointAuthMethod === TokenEndpointAuthMethodEnum::ClientSecretPost) {
            return ['client_id' => $configuration->clientId, 'client_secret' => (string) $configuration->clientSecret];
        }

        return [];
    }

    /**
     * `client_secret_basic` form-encodes id and secret before Base64 (RFC 6749
     * 2.3.1), which plain HTTP basic auth does not do.
     *
     * @return array<string, string>
     */
    private function clientAuthenticationHeaders(ProviderConfigurationData $configuration): array
    {
        if ($configuration->isPublicClient() || $configuration->tokenEndpointAuthMethod !== TokenEndpointAuthMethodEnum::ClientSecretBasic) {
            return [];
        }

        $credentials = urlencode($configuration->clientId).':'.urlencode((string) $configuration->clientSecret);

        return ['Authorization' => 'Basic '.base64_encode($credentials)];
    }
}

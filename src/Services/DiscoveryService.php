<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Qiick\Oidc\Data\DiscoveryDocumentData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Outbound\Ssrf\RemoteUrlGuard;
use Qiick\Outbound\Ssrf\UnsafeUrlException;
use Qiick\Outbound\Ssrf\UrlGuardOptions;

/**
 * Fetches, validates and caches the OpenID Provider metadata of the issuer
 * (OIDC Discovery 1.0).
 *
 * Validation that matters for security:
 * - the document's `issuer` must equal the configured issuer exactly
 *   (Discovery 4.3), otherwise a document served by another party could
 *   redirect logins and token validation elsewhere;
 * - `code` must be a supported response type and, when the IdP lists PKCE
 *   methods, `S256` must be one of them;
 * - browser endpoints must pass the SSRF guard's scheme check.
 *
 * Docker setups (Externa's `compose.oidc.yaml`): `discovery_base` replaces the
 * issuer when fetching the document, and `server_origin` replaces scheme and
 * host of the server-side endpoints. The issuer itself is never rewritten, so
 * `iss` is still checked against what the browser sees.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class DiscoveryService
{
    public const string WELL_KNOWN_PATH = '/.well-known/openid-configuration';

    public function __construct(
        private IdentityProviderHttpService $identityProviderHttp,
        private RemoteUrlGuard $remoteUrlGuard,
        private UrlGuardOptions $urlGuardOptions,
        private CacheRepository $cache,
        private IdentityProviderBackoffService $backoff,
        private int $cacheSeconds,
        private ?string $discoveryBase,
        private ?string $serverOrigin,
    ) {}

    /**
     * @param  bool  $canRequestProvider  false reads the cache only, for a sender over its rate limit
     *
     * @throws IdentityProviderRequestException when the document cannot be fetched or trusted
     */
    public function discover(ProviderConfigurationData $configuration, bool $canRequestProvider = true): DiscoveryDocumentData
    {
        $cacheKey = $this->cacheKey($configuration);
        $cachedAttributes = $this->cache->get($cacheKey);

        /** @var array<string, mixed>|null $cachedAttributes */
        $cachedDocument = is_array($cachedAttributes) ? DiscoveryDocumentData::fromArray($cachedAttributes) : null;

        if ($cachedDocument !== null) {
            return $cachedDocument;
        }

        if (! $canRequestProvider) {
            throw new IdentityProviderRequestException('The discovery document is not cached and this sender may not trigger a request to the identity provider.');
        }

        $discoveryDocument = $this->backoff->attempt($cacheKey, fn (): DiscoveryDocumentData => $this->fetch($configuration));
        $this->cache->put($cacheKey, $discoveryDocument->toArray(), $this->cacheSeconds);

        return $discoveryDocument;
    }

    /**
     * Drops the cached document, for example after the settings changed or
     * when `oidc:configure` tests a new issuer.
     */
    public function forget(ProviderConfigurationData $configuration): void
    {
        $cacheKey = $this->cacheKey($configuration);
        $this->cache->forget($cacheKey);
        $this->backoff->reset($cacheKey);
    }

    public function discoveryUrl(ProviderConfigurationData $configuration): string
    {
        return rtrim($this->discoveryBase ?? $configuration->issuer, '/').self::WELL_KNOWN_PATH;
    }

    /**
     * @throws IdentityProviderRequestException
     */
    private function fetch(ProviderConfigurationData $configuration): DiscoveryDocumentData
    {
        $metadata = $this->identityProviderHttp->getMetadata($this->discoveryUrl($configuration));

        $issuer = $this->requiredUrl($metadata, 'issuer');

        if ($issuer !== $configuration->issuer) {
            throw new IdentityProviderRequestException(
                "Discovery issuer [{$issuer}] does not match the configured issuer [{$configuration->issuer}]."
            );
        }

        $responseTypes = $this->stringList($metadata, 'response_types_supported');

        if ($responseTypes !== null && ! in_array('code', $responseTypes, true)) {
            throw new IdentityProviderRequestException('The IdP does not support the authorization code flow.');
        }

        $codeChallengeMethods = $this->stringList($metadata, 'code_challenge_methods_supported');

        if ($codeChallengeMethods !== null && ! in_array('S256', $codeChallengeMethods, true)) {
            throw new IdentityProviderRequestException('The IdP does not support PKCE with S256.');
        }

        $authorizationEndpoint = $this->requiredUrl($metadata, 'authorization_endpoint');
        $endSessionEndpoint = $this->optionalUrl($metadata, 'end_session_endpoint');

        $this->assertBrowserUrlIsSafe($authorizationEndpoint);

        if ($endSessionEndpoint !== null) {
            $this->assertBrowserUrlIsSafe($endSessionEndpoint);
        }

        $userinfoEndpoint = $this->optionalUrl($metadata, 'userinfo_endpoint');

        return new DiscoveryDocumentData(
            issuer: $issuer,
            authorizationEndpoint: $authorizationEndpoint,
            tokenEndpoint: $this->toServerUrl($this->requiredUrl($metadata, 'token_endpoint')),
            jwksUri: $this->toServerUrl($this->requiredUrl($metadata, 'jwks_uri')),
            userinfoEndpoint: $userinfoEndpoint === null ? null : $this->toServerUrl($userinfoEndpoint),
            endSessionEndpoint: $endSessionEndpoint,
            idTokenSigningAlgorithms: $this->stringList($metadata, 'id_token_signing_alg_values_supported') ?? ['RS256'],
            isAuthorizationResponseIssuerSupported: $this->flag($metadata, 'authorization_response_iss_parameter_supported'),
            isFrontChannelLogoutSupported: $this->flag($metadata, 'frontchannel_logout_supported'),
            isFrontChannelLogoutSessionSupported: $this->flag($metadata, 'frontchannel_logout_session_supported'),
            isBackChannelLogoutSupported: $this->flag($metadata, 'backchannel_logout_supported'),
            isBackChannelLogoutSessionSupported: $this->flag($metadata, 'backchannel_logout_session_supported'),
            acrValuesSupported: $this->stringList($metadata, 'acr_values_supported'),
            isClaimsParameterSupported: $this->flag($metadata, 'claims_parameter_supported'),
        );
    }

    /**
     * @throws IdentityProviderRequestException
     */
    private function assertBrowserUrlIsSafe(string $url): void
    {
        try {
            $this->remoteUrlGuard->assertBrowserUrlIsSafe($url, $this->urlGuardOptions);
        } catch (UnsafeUrlException $exception) {
            throw new IdentityProviderRequestException(
                IdentityProviderHttpService::messageForUnsafeUrl(
                    $exception,
                    (string) parse_url($url, PHP_URL_HOST),
                ),
                previous: $exception,
            );
        }
    }

    private function toServerUrl(string $url): string
    {
        if ($this->serverOrigin === null) {
            return $url;
        }

        // preg_replace() returns null only on a regex engine error.
        return preg_replace('#^https?://[^/]+#i', rtrim($this->serverOrigin, '/'), $url) ?? $url;
    }

    /**
     * Hash payload is issuer, discovery base and server origin separated by NUL
     * so a common prefix cannot collide (e.g. `/realms/a` vs `/realms/ab`).
     */
    private function cacheKey(ProviderConfigurationData $configuration): string
    {
        $payload = implode("\0", [
            $configuration->issuer,
            $this->discoveryBase ?? '',
            $this->serverOrigin ?? '',
        ]);

        return 'oidc:v1:discovery:'.hash('sha256', $payload);
    }

    /**
     * @param  array<array-key, mixed>  $metadata
     *
     * @throws IdentityProviderRequestException
     */
    private function requiredUrl(array $metadata, string $key): string
    {
        return $this->optionalUrl($metadata, $key)
            ?? throw new IdentityProviderRequestException("Discovery document has no [{$key}].");
    }

    /**
     * @param  array<array-key, mixed>  $metadata
     */
    private function optionalUrl(array $metadata, string $key): ?string
    {
        $value = $metadata[$key] ?? null;

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * A boolean metadata flag: only a JSON `true` counts, and an absent or
     * malformed value is the spec default `false` (DISC §3, FCL §3, BCL §2.1,
     * RFC 9207 §3).
     *
     * @param  array<array-key, mixed>  $metadata
     */
    private function flag(array $metadata, string $key): bool
    {
        return ($metadata[$key] ?? false) === true;
    }

    /**
     * @param  array<array-key, mixed>  $metadata
     * @return list<string>|null null when the key is absent
     */
    private function stringList(array $metadata, string $key): ?array
    {
        $value = $metadata[$key] ?? null;

        if (! is_array($value)) {
            return null;
        }

        return array_values(array_filter($value, is_string(...)));
    }
}

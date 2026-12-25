<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

use TypeError;

/**
 * The parts of an OpenID Provider metadata document (OIDC Discovery 1.0, 3)
 * the package uses, after validation and the optional Docker host rewrite.
 *
 * `authorizationEndpoint` and `endSessionEndpoint` are browser URLs and are
 * never rewritten. The other endpoints are called by the server.
 *
 * The capability flags are informational: they default
 * to false as in their specs, and the package never refuses an IdP for one.
 * They are trailing and optional, so a discovery document cached by an older
 * release still rebuilds.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class DiscoveryDocumentData
{
    /**
     * @param  list<string>  $idTokenSigningAlgorithms  `id_token_signing_alg_values_supported`
     * @param  list<string>|null  $acrValuesSupported  `acr_values_supported` (DISC §3), null when not advertised
     */
    public function __construct(
        public string $issuer,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public string $jwksUri,
        public ?string $userinfoEndpoint,
        public ?string $endSessionEndpoint,
        public array $idTokenSigningAlgorithms,
        public bool $isAuthorizationResponseIssuerSupported,
        public bool $isFrontChannelLogoutSupported = false,
        public bool $isFrontChannelLogoutSessionSupported = false,
        public bool $isBackChannelLogoutSupported = false,
        public bool $isBackChannelLogoutSessionSupported = false,
        public ?array $acrValuesSupported = null,
        public bool $isClaimsParameterSupported = false,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'issuer' => $this->issuer,
            'authorizationEndpoint' => $this->authorizationEndpoint,
            'tokenEndpoint' => $this->tokenEndpoint,
            'jwksUri' => $this->jwksUri,
            'userinfoEndpoint' => $this->userinfoEndpoint,
            'endSessionEndpoint' => $this->endSessionEndpoint,
            'idTokenSigningAlgorithms' => $this->idTokenSigningAlgorithms,
            'isAuthorizationResponseIssuerSupported' => $this->isAuthorizationResponseIssuerSupported,
            'isFrontChannelLogoutSupported' => $this->isFrontChannelLogoutSupported,
            'isFrontChannelLogoutSessionSupported' => $this->isFrontChannelLogoutSessionSupported,
            'isBackChannelLogoutSupported' => $this->isBackChannelLogoutSupported,
            'isBackChannelLogoutSessionSupported' => $this->isBackChannelLogoutSessionSupported,
            'acrValuesSupported' => $this->acrValuesSupported,
            'isClaimsParameterSupported' => $this->isClaimsParameterSupported,
        ];
    }

    /**
     * Rebuilds the value from the cached array written by toArray(). A newer
     * release that shares the cache (a rollback, a rolling deploy) may have
     * written fields this one does not know: they are left out. Null when a
     * field this one needs is missing or has another type, so the caller reads
     * the document from the IdP again.
     *
     * @param  array<string, mixed>  $attributes
     */
    public static function fromArray(array $attributes): ?self
    {
        $attributes = array_filter($attributes, static fn (string $name): bool => property_exists(self::class, $name), ARRAY_FILTER_USE_KEY);

        /** @var array{issuer: string, authorizationEndpoint: string, tokenEndpoint: string, jwksUri: string, userinfoEndpoint: ?string, endSessionEndpoint: ?string, idTokenSigningAlgorithms: list<string>, isAuthorizationResponseIssuerSupported: bool, isFrontChannelLogoutSupported?: bool, isFrontChannelLogoutSessionSupported?: bool, isBackChannelLogoutSupported?: bool, isBackChannelLogoutSessionSupported?: bool, acrValuesSupported?: ?list<string>, isClaimsParameterSupported?: bool} $attributes */
        try {
            return new self(...$attributes);
        } catch (TypeError) {
            return null;
        }
    }
}

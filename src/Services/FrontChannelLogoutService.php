<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Exceptions\InvalidCallbackException;
use Qiick\Oidc\Exceptions\OidcException;

/**
 * Handles a front-channel logout request (OpenID Connect Front-Channel Logout
 * 1.0): checks the `iss` and `sid` the IdP's iframe sends and records the
 * logout. The request carries no signature, so the issuer must be exactly the
 * configured one and only that session is ended.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class FrontChannelLogoutService
{
    public function __construct(
        private ProviderConfigurationRepositoryContract $configurationRepository,
        private SessionRevocationService $sessionRevocation,
    ) {}

    /**
     * Records the logout and returns the issuer's origin, the only page that
     * may frame the response.
     *
     * @throws InvalidCallbackException when `iss` or `sid` is missing or not acceptable
     */
    public function handle(mixed $issuer, mixed $sessionId): string
    {
        if (! is_string($issuer) || $issuer === '' || ! is_string($sessionId) || $sessionId === '') {
            throw new InvalidCallbackException('Front-channel logout requires both [iss] and [sid].');
        }

        // The revocation table keeps `sid` in a 255-character column.
        if (strlen($sessionId) > 255) {
            throw new InvalidCallbackException('Front-channel logout [sid] is longer than 255 characters.');
        }

        if (trim($sessionId) !== $sessionId) {
            throw new InvalidCallbackException('Front-channel logout [sid] has leading or trailing whitespace.');
        }

        // FCL §2 uses the complete issuer and session ID to identify a session.
        if (IdentityIdentifierService::hasInvalidCharacters($issuer) || IdentityIdentifierService::hasInvalidCharacters($sessionId)) {
            throw new InvalidCallbackException('Front-channel logout [iss] or [sid] contains invalid characters.');
        }

        // An app repository can say enabled yet fail to build its settings.
        try {
            $configuredIssuer = $this->configurationRepository->configuration()->issuer;
        } catch (OidcException) {
            throw new InvalidCallbackException('Front-channel logout is not configured.');
        }

        if ($issuer !== $configuredIssuer) {
            throw new InvalidCallbackException('Front-channel logout [iss] does not match the configured issuer.');
        }

        $this->sessionRevocation->revoke(new LogoutTokenData(
            issuer: $issuer,
            subject: null,
            sessionId: $sessionId,
            tokenId: null,
            expiresAt: null,
            channel: LogoutTokenData::FrontChannel,
        ));

        return $this->issuerOrigin($issuer);
    }

    /**
     * Scheme + host (+ port) of the configured issuer for frame-ancestors.
     */
    private function issuerOrigin(string $issuer): string
    {
        $scheme = parse_url($issuer, PHP_URL_SCHEME);
        $host = parse_url($issuer, PHP_URL_HOST);
        $port = parse_url($issuer, PHP_URL_PORT);

        // parse_url() leaves out an empty scheme or host rather than returning ''.
        if (! is_string($scheme) || ! is_string($host)) {
            return "'none'";
        }

        return $scheme.'://'.$host.($port !== null ? ':'.$port : '');
    }
}

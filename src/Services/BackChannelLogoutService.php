<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Firebase\JWT\JWT;
use Illuminate\Support\Str;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;
use Qiick\Oidc\Models\UserIdentity;
use stdClass;

/**
 * Handles a back-channel logout request (OpenID Connect Back-Channel Logout
 * 1.0): validates the `logout_token` and records the logout.
 *
 * Validation (section 2.6), on top of the shared JWT checks (signature, `iss`,
 * `aud`, `exp`, `iat`):
 * - the header `typ` is `logout+jwt` (section 2.4, RFC 8725 §3.11). The spec
 *   only RECOMMENDS it, but Keycloak 25+, Duende IdentityServer and Signaculum
 *   send it, so a token without it, or typed as another JWT (`JWT`, `at+jwt`),
 *   is refused rather than trusted on its claims alone;
 * - `events` has the back-channel logout member, a JSON object, so an id_token or another
 *   JWT for this client cannot be replayed as a logout;
 * - `nonce` is absent, for the same reason;
 * - `sub`, `sid` or both are present;
 * - `jti` is present and seen only once while the token is valid.
 *
 * The endpoint is public and unauthenticated by design; the signature is the
 * authentication. The JWKS refetch cooldown keeps forged `kid` values from
 * turning it into an amplifier against the IdP.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class BackChannelLogoutService
{
    public const string LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /** Back-Channel Logout 1.0 §2.4, in JwtValidatorService::headerType() form. */
    public const string LOGOUT_TOKEN_TYPE = 'logout+jwt';

    public function __construct(
        private ProviderConfigurationRepositoryContract $configurationRepository,
        private DiscoveryService $discovery,
        private JwtValidatorService $jwtValidator,
        private SessionRevocationService $sessionRevocation,
    ) {}

    /**
     * @throws InvalidTokenException when the logout_token is not acceptable
     * @throws IdentityProviderRequestException when discovery or the JWKS fails
     * @throws OidcNotConfiguredException
     */
    public function handle(#[\SensitiveParameter] string $logoutToken): LogoutTokenData
    {
        $configuration = $this->configurationRepository->configuration();
        $discovery = $this->discovery->discover($configuration);
        $claims = $this->jwtValidator->validate($logoutToken, $discovery, $configuration);

        if ($this->jwtValidator->headerType($logoutToken) !== self::LOGOUT_TOKEN_TYPE) {
            throw new InvalidTokenException('logout_token header [typ] is not logout+jwt.');
        }

        $events = $claims['events'] ?? null;

        if (! is_array($events) || ! array_key_exists(self::LOGOUT_EVENT, $events) || ! $this->isLogoutEventAnObject($logoutToken)) {
            throw new InvalidTokenException('logout_token has no back-channel logout event.');
        }

        if (array_key_exists('nonce', $claims)) {
            throw new InvalidTokenException('logout_token must not contain [nonce].');
        }

        $subject = $this->optionalString($claims, 'sub');
        $sessionId = $this->optionalString($claims, 'sid');

        if ($subject === null && $sessionId === null) {
            throw new InvalidTokenException('logout_token has neither [sub] nor [sid].');
        }

        // As for the id_token: under a PAD SPACE collation an untrimmed `sub` compares equal to
        // another identity's and would cycle that user's remember token.
        if ($subject !== null && trim($subject) !== $subject) {
            throw new InvalidTokenException('logout_token [sub] has leading or trailing whitespace.');
        }

        $tokenId = $this->optionalString($claims, 'jti');

        if ($tokenId === null) {
            throw new InvalidTokenException('logout_token has no [jti].');
        }

        // Replay (BCL §2.6 step 8) is refused by a unique key on the revocation
        // ledger. Keep the NumericDate intact until the retention bound is checked.
        $expiresAtClaim = $claims['exp'] ?? null;

        $logout = new LogoutTokenData(
            issuer: $discovery->issuer,
            subject: $subject,
            sessionId: $sessionId,
            tokenId: $tokenId,
            expiresAt: is_int($expiresAtClaim) || is_float($expiresAtClaim) ? $expiresAtClaim : null,
            channel: LogoutTokenData::BackChannel,
        );
        $this->sessionRevocation->revoke($logout);

        if ($subject !== null) {
            $this->cycleRememberToken($discovery->issuer, $subject);
        }

        return $logout;
    }

    /**
     * A remember-me cookie would log the user back in after the session ended,
     * and a new session carries no SSO identity to revoke. Cycling the linked
     * user's remember token makes every such cookie invalid. It only matters
     * when `oidc.remember` is on (or the user also signed in locally with
     * "remember me"); active sessions are handled by the revocation.
     */
    private function cycleRememberToken(string $issuer, string $subject): void
    {
        $user = UserIdentity::query()
            ->where('issuer', $issuer)
            ->where('subject', $subject)
            ->first()
            ?->user;

        // Eloquent returns '' for a missing token; other user models may return null.
        if ($user === null || (string) $user->getRememberToken() === '') {
            return;
        }

        $user->setRememberToken(Str::random(60));
        $user->timestamps = false;
        $user->save();
    }

    /**
     * BCL §2.4: the logout event member's value is a JSON object. The validated
     * claims are PHP arrays, where `{}` and `[]` look the same, so the already
     * verified payload is read again with objects kept.
     */
    private function isLogoutEventAnObject(#[\SensitiveParameter] string $logoutToken): bool
    {
        // The signature check already decoded this segment, and the caller found `events` to be an object.
        $payload = json_decode(JWT::urlsafeB64Decode(explode('.', $logoutToken)[1]));

        $events = $payload instanceof stdClass ? ($payload->events ?? null) : null;

        return $events instanceof stdClass && ($events->{self::LOGOUT_EVENT} ?? null) instanceof stdClass;
    }

    /**
     * @param  array<array-key, mixed>  $claims
     */
    private function optionalString(array $claims, string $name): ?string
    {
        $value = $claims[$name] ?? null;

        if (! is_string($value) || $value === '') {
            return null;
        }

        // The revocation table keeps `sub`, `sid` and `jti` in 255-character
        // columns (OIDC Core 2 caps `sub` there too); MySQL would truncate a
        // longer value or refuse the row.
        if (strlen($value) > 255) {
            throw new InvalidTokenException("logout_token [{$name}] is longer than 255 characters.");
        }

        // BCL §2.4 identifies the exact subject, session and replay identifier.
        if (IdentityIdentifierService::hasInvalidCharacters($value)) {
            throw new InvalidTokenException("logout_token [{$name}] contains invalid characters.");
        }

        return $value;
    }
}

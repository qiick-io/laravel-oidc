<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

use Closure;
use Firebase\JWT\JWT;
use JsonSerializable;
use LogicException;
use SensitiveParameter;
use SensitiveParameterValue;
use Throwable;

/**
 * The result of a successful authorization code flow: who the IdP says the
 * user is, after the id_token passed every check.
 *
 * The identity key is the pair (issuer, subject), never the email. The raw
 * id_token is kept for RP-initiated logout (`id_token_hint`); the access token
 * only lives for the current request (userinfo) and is not stored.
 *
 * Trust-sensitive claims (`auth_time`, `amr`, `acr`) are read from this
 * validated id_token payload only (OIDC Core 2).
 */
final readonly class AuthenticatedIdentityData implements JsonSerializable
{
    /** @var Closure(): string */
    private Closure $readIdToken;

    /** @var Closure(): string */
    private Closure $readAccessToken;

    /**
     * PHP decodes numeric JSON claim names as integer array keys.
     *
     * @param  array<array-key, mixed>  $claims  verified claims plus permitted UserInfo claims
     * @param  bool  $isRequestedAuthenticationContextMet  false when the login asked for an `acr` and the
     *                                                     id_token has none of the requested values, and always for a
     *                                                     step-up, where the package does not know what was asked: read acr()
     * @param  int|null  $callbackStartedAt  the RP clock at the start of the callback, for logout ordering
     */
    public function __construct(
        public string $issuer,
        public string $subject,
        public array $claims,
        #[SensitiveParameter] string $idToken,
        #[SensitiveParameter] string $accessToken,
        public ?string $sessionId,
        public bool $isRequestedAuthenticationContextMet = true,
        public ?int $callbackStartedAt = null,
    ) {
        $this->readIdToken = self::protectToken($idToken);
        $this->readAccessToken = self::protectToken($accessToken);
    }

    /** The raw ID token, needed for RP-initiated logout. */
    public function idToken(): string
    {
        return ($this->readIdToken)();
    }

    /** The raw access token, available for in-request use. */
    public function accessToken(): string
    {
        return ($this->readAccessToken)();
    }

    /**
     * Export identity metadata without credentials or profile claims. Log formatters may use JSON.
     *
     * @return array{issuer: string, subject: string, isRequestedAuthenticationContextMet: bool, callbackStartedAt: int|null}
     */
    public function jsonSerialize(): array
    {
        return [
            'issuer' => $this->issuer,
            'subject' => $this->subject,
            'isRequestedAuthenticationContextMet' => $this->isRequestedAuthenticationContextMet,
            'callbackStartedAt' => $this->callbackStartedAt,
        ];
    }

    /** @return array{issuer: string, subject: string, isRequestedAuthenticationContextMet: bool, callbackStartedAt: int|null} */
    public function __debugInfo(): array
    {
        return $this->jsonSerialize();
    }

    /** A validated identity is request data and must not go into a cache or queue payload. */
    public function __serialize(): never
    {
        throw new LogicException('An authenticated OIDC identity cannot be serialized.');
    }

    /**
     * Reject previously serialized identities as well. A trusted identity cannot be restored from a payload.
     *
     * @param  array<array-key, mixed>  $properties
     */
    public function __unserialize(#[SensitiveParameter] array $properties): never
    {
        throw new LogicException('An authenticated OIDC identity cannot be unserialized.');
    }

    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    /**
     * Unix `auth_time` from the validated id_token, or null when absent.
     */
    public function authTime(): ?int
    {
        $authenticationTime = $this->claim('auth_time');

        return is_int($authenticationTime) ? $authenticationTime : null;
    }

    /**
     * Authentication Context Class Reference (`acr`), when the IdP sent one.
     */
    public function acr(): ?string
    {
        $authenticationContext = $this->claim('acr');

        return is_string($authenticationContext) && $authenticationContext !== '' ? $authenticationContext : null;
    }

    /**
     * Authentication Method References (`amr`) as a list of strings (RFC 8176).
     *
     * @return list<string>|null
     */
    public function amr(): ?array
    {
        $authenticationMethods = $this->claim('amr');

        if (! is_array($authenticationMethods)) {
            return null;
        }

        $stringMethods = [];

        foreach ($authenticationMethods as $authenticationMethod) {
            if (! is_string($authenticationMethod) || $authenticationMethod === '') {
                return null;
            }

            $stringMethods[] = $authenticationMethod;
        }

        return $stringMethods;
    }

    /**
     * Signing `alg` from the validated id_token JOSE header (already checked).
     */
    public function idTokenAlgorithm(): ?string
    {
        $segments = explode('.', $this->idToken());

        if (count($segments) !== 3) {
            return null;
        }

        try {
            $header = json_decode(JWT::urlsafeB64Decode($segments[0]), true, flags: JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }

        $algorithm = is_array($header) ? $header['alg'] ?? null : null;

        return is_string($algorithm) && $algorithm !== '' ? $algorithm : null;
    }

    /**
     * Given and family name from `given_name` / `family_name`, or from `name`
     * split on its last word; null when the IdP sent no name at all.
     */
    public function personName(): ?PersonNameData
    {
        return PersonNameData::fromClaims($this->claims);
    }

    /**
     * Casting a DTO to an array bypasses PHP visibility and __debugInfo(). A closure keeps
     * the token out of that cast, and the wrapped capture stays hidden in native dumps.
     *
     * @return Closure(): string
     */
    private static function protectToken(#[SensitiveParameter] string $token): Closure
    {
        $sensitiveToken = new SensitiveParameterValue($token);

        return static function () use ($sensitiveToken): string {
            /** @var string $value */
            $value = $sensitiveToken->getValue();

            return $value;
        };
    }
}

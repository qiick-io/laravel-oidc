<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

use Closure;
use LogicException;
use Qiick\Oidc\Enums\TokenEndpointAuthMethodEnum;
use Qiick\Oidc\Factories\SecretReaderFactory;
use SensitiveParameter;

/**
 * The settings of one OIDC provider as the app resolved them, from config or
 * from its own settings table.
 *
 * The client secret is not a property, so dump(), dd(), var_dump(), print_r(),
 * var_export(), an array cast and stack traces never show it. Read it with clientSecret().
 *
 * @property-read string|null $clientSecret deprecated since 1.0.0-rc.13, removed in 1.0.0: call clientSecret()
 */
final readonly class ProviderConfigurationData
{
    private const string DEPRECATED_CLIENT_SECRET_PROPERTY = 'clientSecret';

    /** @var list<string> always contains `openid` */
    public array $scopes;

    /** @var Closure(): (string|null) */
    private Closure $readClientSecret;

    /**
     * @param  list<string>  $scopes  `openid` is added when it is missing: without it the request is not OIDC (OIDC Core 3.1.2.1)
     * @param  int|null  $maxAge  seconds sent as `max_age` (OIDC Core 3.1.2.1); null sends none
     */
    public function __construct(
        public string $issuer,
        public string $clientId,
        #[SensitiveParameter] ?string $clientSecret,
        public string $redirectUri,
        array $scopes,
        public TokenEndpointAuthMethodEnum $tokenEndpointAuthMethod = TokenEndpointAuthMethodEnum::ClientSecretBasic,
        public ?string $postLogoutRedirectUri = null,
        public ?int $maxAge = null,
    ) {
        $this->scopes = array_values(array_unique(['openid', ...$scopes]));
        $this->readClientSecret = SecretReaderFactory::make($clientSecret);
    }

    /** The client secret for the token endpoint; null for a public client. */
    public function clientSecret(): ?string
    {
        return ($this->readClientSecret)();
    }

    public function isPublicClient(): bool
    {
        $clientSecret = $this->clientSecret();

        return $clientSecret === null || $clientSecret === '';
    }

    /**
     * Keeps `$configuration->clientSecret` working for the rest of the 1.0 release candidates.
     *
     * @deprecated since 1.0.0-rc.13, removed in 1.0.0: call clientSecret()
     */
    public function __get(string $name): ?string
    {
        if ($name !== self::DEPRECATED_CLIENT_SECRET_PROPERTY) {
            throw new LogicException(sprintf('Undefined property %s::$%s.', self::class, $name));
        }

        trigger_error(sprintf('Since qiick/laravel-oidc 1.0.0-rc.13: reading %s::$clientSecret is deprecated, call clientSecret() instead.', self::class), E_USER_DEPRECATED);

        return $this->clientSecret();
    }

    /** A cache or queue payload would hold the client secret: build the object from the app's settings instead. */
    public function __serialize(): never
    {
        throw new LogicException('An OIDC provider configuration cannot be serialized.');
    }

    /**
     * A payload written before rc.13 holds the client secret in clear: refuse it, without naming its contents.
     *
     * @param  array<array-key, mixed>  $properties
     */
    public function __unserialize(#[SensitiveParameter] array $properties): never
    {
        throw new LogicException('An OIDC provider configuration cannot be unserialized. Rebuild it from the app settings.');
    }

    /** Keeps `isset()` and `??` on the deprecated property working. */
    public function __isset(string $name): bool
    {
        return $name === self::DEPRECATED_CLIENT_SECRET_PROPERTY && $this->clientSecret() !== null;
    }
}

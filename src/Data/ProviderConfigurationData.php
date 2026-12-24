<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

use Qiick\Oidc\Enums\TokenEndpointAuthMethodEnum;

/**
 * The settings of one OIDC provider as the app resolved them, from config or
 * from its own settings table.
 */
final readonly class ProviderConfigurationData
{
    /** @var list<string> always contains `openid` */
    public array $scopes;

    /**
     * @param  list<string>  $scopes  `openid` is added when it is missing: without it the request is not OIDC (OIDC Core 3.1.2.1)
     * @param  int|null  $maxAge  seconds sent as `max_age` (OIDC Core 3.1.2.1); null sends none
     */
    public function __construct(
        public string $issuer,
        public string $clientId,
        #[\SensitiveParameter]
        public ?string $clientSecret,
        public string $redirectUri,
        array $scopes,
        public TokenEndpointAuthMethodEnum $tokenEndpointAuthMethod = TokenEndpointAuthMethodEnum::ClientSecretBasic,
        public ?string $postLogoutRedirectUri = null,
        public ?int $maxAge = null,
    ) {
        $this->scopes = array_values(array_unique(['openid', ...$scopes]));
    }

    public function isPublicClient(): bool
    {
        return $this->clientSecret === null || $this->clientSecret === '';
    }
}

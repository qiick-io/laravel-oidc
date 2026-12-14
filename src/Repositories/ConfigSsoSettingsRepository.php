<?php

declare(strict_types=1);

namespace Qiick\Oidc\Repositories;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\Oidc\Contracts\SsoSettingsContract;

/**
 * The default {@see SsoSettingsContract}: the values in `config/oidc.php`, which reads no
 * environment variable for them. A product binds its own settings instead.
 */
final readonly class ConfigSsoSettingsRepository implements SsoSettingsContract
{
    public function __construct(private ConfigRepository $config) {}

    public function isEnabled(): bool
    {
        return $this->config->get('oidc.enabled') === true;
    }

    public function isUserProvisioningEnabled(): bool
    {
        return $this->config->get('oidc.provision_users') === true;
    }

    public function isAutoLinkEnabled(): bool
    {
        return $this->config->get('oidc.auto_link') === true;
    }

    public function isSsoOnlyEnabled(): bool
    {
        return $this->config->get('oidc.sso_only') === true;
    }

    public function isFrontChannelLogoutEnabled(): bool
    {
        return $this->config->get('oidc.frontchannel_logout.enabled') === true;
    }
}

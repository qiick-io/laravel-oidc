<?php

declare(strict_types=1);

namespace Qiick\Oidc\Contracts;

/**
 * The SSO switches an administrator changes at runtime. There are no environment switches:
 * a product binds this contract to audited, permission-checked settings in its UI. The
 * default implementation reads the shipped `config/oidc.php` defaults, which are all off.
 *
 * The package resolves the binding whenever it builds a login or logout service, so a
 * change applies to the next request. Return false when the settings store cannot be read:
 * off is the safe state of every switch here.
 */
interface SsoSettingsContract
{
    /** SSO login is on (`oidc.enabled`). The issuer and client id must also be set. */
    public function isEnabled(): bool;

    /** Just-in-time provisioning of a local user on the first SSO login (`oidc.provision_users`). */
    public function isUserProvisioningEnabled(): bool;

    /** Linking an SSO identity to a local user with the same verified email (`oidc.auto_link`). */
    public function isAutoLinkEnabled(): bool;

    /** SSO-only mode: only break-glass accounts may still use a password (`oidc.sso_only`). */
    public function isSsoOnlyEnabled(): bool;

    /** The OIDC Front-Channel Logout 1.0 endpoint (`oidc.frontchannel_logout.enabled`). */
    public function isFrontChannelLogoutEnabled(): bool;
}

<?php

declare(strict_types=1);

use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\SsoOnlyModeService;
use Qiick\Oidc\Tests\Support\User;

/**
 * The SSO switches are application settings behind SsoSettingsContract, not environment
 * variables: a bound product setting wins over the config defaults on the next request.
 */
function bindSsoSettings(bool $isEnabled = true, bool $isProvisioningOn = false, bool $isAutoLinkOn = false, bool $isSsoOnly = false, bool $isFrontChannelOn = false): void
{
    app()->instance(SsoSettingsContract::class, new readonly class($isEnabled, $isProvisioningOn, $isAutoLinkOn, $isSsoOnly, $isFrontChannelOn) implements SsoSettingsContract
    {
        public function __construct(
            private bool $isEnabledSetting,
            private bool $isProvisioningOn,
            private bool $isAutoLinkOn,
            private bool $isSsoOnly,
            private bool $isFrontChannelOn,
        ) {}

        public function isEnabled(): bool
        {
            return $this->isEnabledSetting;
        }

        public function isUserProvisioningEnabled(): bool
        {
            return $this->isProvisioningOn;
        }

        public function isAutoLinkEnabled(): bool
        {
            return $this->isAutoLinkOn;
        }

        public function isSsoOnlyEnabled(): bool
        {
            return $this->isSsoOnly;
        }

        public function isFrontChannelLogoutEnabled(): bool
        {
            return $this->isFrontChannelOn;
        }
    });
}

it('turns SSO on and off from the bound setting, over the config switch', function (): void {
    fakeProvider();

    bindSsoSettings(isEnabled: false);
    expect(app(ProviderConfigurationRepositoryContract::class)->isEnabled())->toBeFalse();

    config(['oidc.enabled' => false]);
    bindSsoSettings(isEnabled: true);
    expect(app(ProviderConfigurationRepositoryContract::class)->isEnabled())->toBeTrue();
});

it('passes the deploy check when the bound setting disables SSO despite stale published config', function (): void {
    config([
        'oidc.enabled' => true,
        'database.default' => 'oidc-check',
        'database.connections.oidc-check' => ['driver' => 'sqlite', 'database' => ':memory:'],
    ]);
    bindSsoSettings(isEnabled: false);

    $this->artisan('oidc:check')
        ->expectsOutputToContain('Remove the stale oidc.enabled override')
        ->expectsOutput('OIDC is disabled.')
        ->assertSuccessful();
});

it('uses the enable switch to diagnose incomplete credentials in a custom provider repository', function (bool $isEnabled): void {
    bindSsoSettings(isEnabled: $isEnabled);
    $repository = Mockery::mock(ProviderConfigurationRepositoryContract::class);
    $repository->allows('isEnabled')->andReturnFalse();
    $repository->allows('configuration')->andThrow(OidcNotConfiguredException::class);
    app()->instance(ProviderConfigurationRepositoryContract::class, $repository);

    $this->artisan('oidc:check')
        ->expectsOutputToContain($isEnabled ? 'Issuer and client id are required' : 'OIDC is disabled.')
        ->assertExitCode($isEnabled ? 1 : 0);
})->with(['enabled with incomplete credentials' => true, 'disabled' => false]);

it('provisions and auto-links only when the bound setting says so', function (): void {
    $identityProvider = fakeProvider(['provision_users' => true, 'auto_link' => true]);
    localUser('ada@example.com');

    bindSsoSettings();
    assertRefused(ssoLogin($this, $identityProvider, ['sub' => 'user-42', 'email' => 'ada@example.com']), LoginRefusalReasonEnum::NoLinkedUser);

    bindSsoSettings(isAutoLinkOn: true);
    ssoLogin($this, $identityProvider, ['sub' => 'user-42', 'email' => 'ada@example.com'])->assertRedirect('/');
    auth()->logout();

    bindSsoSettings(isProvisioningOn: true);
    ssoLogin($this, $identityProvider, ['sub' => 'user-43', 'email' => 'new@example.com'])->assertRedirect('/');

    expect(UserIdentity::query()->count())->toBe(2)
        ->and(User::query()->where('email', 'new@example.com')->exists())->toBeTrue();
});

it('follows the bound setting for SSO-only mode and front-channel logout', function (): void {
    fakeProvider(['sso_only' => true, 'frontchannel_logout.enabled' => true]);

    bindSsoSettings();
    expect(app(SsoOnlyModeService::class)->isActive())->toBeFalse();
    $this->get('/auth/oidc/frontchannel-logout')->assertNotFound();

    bindSsoSettings(isSsoOnly: true, isFrontChannelOn: true);
    expect(app(SsoOnlyModeService::class)->isActive())->toBeTrue();
    $this->get('/auth/oidc/frontchannel-logout')->assertStatus(400);
});

it('lets oidc:configure check a setup the setting has off, without turning it on', function (): void {
    fakeProvider();
    bindSsoSettings(isEnabled: false);

    $this->artisan('oidc:configure')->assertSuccessful();

    expect(app(SsoSettingsContract::class)->isEnabled())->toBeFalse()
        ->and(app(ProviderConfigurationRepositoryContract::class)->isEnabled())->toBeFalse();
});

it('keeps SSO-only mode enforced and logouts delivered while the settings store is unreadable', function (): void {
    $identityProvider = fakeProvider(['sso_only' => true]);
    $user = localUser('ada@example.com');
    app()->instance(SsoSettingsContract::class, Mockery::mock(SsoSettingsContract::class, static function ($mock): void {
        foreach (['isEnabled', 'isUserProvisioningEnabled', 'isAutoLinkEnabled', 'isSsoOnlyEnabled', 'isFrontChannelLogoutEnabled'] as $method) {
            $mock->allows($method)->andThrow(new RuntimeException('settings store down'));
        }
    }));

    $ssoOnlyMode = app(SsoOnlyModeService::class);
    $loginOptions = $ssoOnlyMode->loginOptions(request());

    expect($ssoOnlyMode->isActive())->toBeTrue()
        ->and($ssoOnlyMode->canUseLocalLogin($user))->toBeFalse()
        ->and($loginOptions->isSsoOnly)->toBeTrue()
        ->and($loginOptions->isSsoAvailable)->toBeFalse()
        ->and($loginOptions->isPasswordLoginVisible)->toBeFalse();

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $identityProvider->sign($identityProvider->logoutTokenClaims([]), ['typ' => 'logout+jwt']),
    ])->assertOk();

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

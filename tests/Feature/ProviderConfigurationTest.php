<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Config;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Enums\TokenEndpointAuthMethodEnum;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;

function enableConfiguredProvider(): void
{
    Config::set('oidc.enabled', true);
    Config::set('oidc.issuer', ' https://idp.example.com/realms/test ');
    Config::set('oidc.client_id', 'laravel-app');
    Config::set('oidc.client_secret', 'secret');
}

it('is disabled until enabled, issuer and client id are all set', function (): void {
    $repository = app(ProviderConfigurationRepositoryContract::class);

    expect($repository->isEnabled())->toBeFalse();

    Config::set('oidc.enabled', true);
    Config::set('oidc.issuer', 'https://idp.example.com');
    expect($repository->isEnabled())->toBeFalse();

    Config::set('oidc.client_id', 'laravel-app');
    expect($repository->isEnabled())->toBeTrue();
});

it('refuses to build a configuration while disabled', function (): void {
    app(ProviderConfigurationRepositoryContract::class)->configuration();
})->throws(OidcNotConfiguredException::class);

it('refuses to build a configuration that is complete but switched off', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.enabled', false);

    app(ProviderConfigurationRepositoryContract::class)->configuration();
})->throws(OidcNotConfiguredException::class);

it('refuses to build a configuration that is switched on but incomplete', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.client_id', null);

    app(ProviderConfigurationRepositoryContract::class)->configuration();
})->throws(OidcNotConfiguredException::class);

it('builds the configuration with the default callback and openid always first', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.scopes', ['profile', 'email', 'qiick.orgs', 'openid', '']);

    $configuration = app(ProviderConfigurationRepositoryContract::class)->configuration();

    expect($configuration->issuer)->toBe('https://idp.example.com/realms/test')
        ->and($configuration->redirectUri)->toBe('http://localhost/auth/oidc/callback')
        ->and($configuration->scopes)->toBe(['openid', 'profile', 'email', 'qiick.orgs'])
        ->and($configuration->tokenEndpointAuthMethod)->toBe(TokenEndpointAuthMethodEnum::ClientSecretBasic)
        ->and($configuration->isPublicClient())->toBeFalse();
});

it('adds openid to the scopes of a configuration an app builds itself', function (array $scopes, array $sentScopes): void {
    $configuration = new ProviderConfigurationData('https://idp.example.com', 'client', null, 'https://app.example.com/callback', $scopes);

    expect($configuration->scopes)->toBe($sentScopes);
})->with([
    'missing' => [['profile', 'email'], ['openid', 'profile', 'email']],
    'present' => [['email', 'openid', 'email'], ['openid', 'email']],
    'none' => [[], ['openid']],
]);

it('treats an empty secret as a public client and honours an explicit redirect uri', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.client_secret', '');
    Config::set('oidc.redirect_uri', 'https://app.example.com/sso/callback');
    Config::set('oidc.token_endpoint_auth_method', 'client_secret_post');

    $configuration = app(ProviderConfigurationRepositoryContract::class)->configuration();

    expect($configuration->isPublicClient())->toBeTrue()
        ->and($configuration->redirectUri)->toBe('https://app.example.com/sso/callback')
        ->and($configuration->tokenEndpointAuthMethod)->toBe(TokenEndpointAuthMethodEnum::ClientSecretPost);
});

it('keeps the scopes a list when a duplicate openid sits in the middle', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.scopes', ['profile', 'openid', 'email']);

    expect(app(ProviderConfigurationRepositoryContract::class)->configuration()->scopes)->toBe(['openid', 'profile', 'email']);
});

it('reads max_age as whole seconds from config or env', function (mixed $configuredMaxAge, ?int $maxAge): void {
    enableConfiguredProvider();
    Config::set('oidc.mfa.max_age', $configuredMaxAge);

    expect(app(ProviderConfigurationRepositoryContract::class)->configuration()->maxAge)->toBe($maxAge);
})->with([
    'unset' => [null, null],
    'integer' => [300, 300],
    'zero' => [0, 0],
    'env string' => ['300', 300],
    'negative' => [-1, null],
    'negative string' => ['-5', null],
    'not a number' => ['soon', null],
]);

it('treats a blank secret as no secret and trims the configured values', function (): void {
    enableConfiguredProvider();
    Config::set('oidc.client_secret', '   ');
    Config::set('oidc.client_id', ' laravel-app ');

    $configuration = app(ProviderConfigurationRepositoryContract::class)->configuration();

    expect($configuration->clientSecret())->toBeNull()
        ->and($configuration->clientId)->toBe('laravel-app');
});

it('reads a token endpoint auth method with surrounding spaces and defaults an unknown one', function (string $configuredMethod, TokenEndpointAuthMethodEnum $method): void {
    enableConfiguredProvider();
    Config::set('oidc.token_endpoint_auth_method', $configuredMethod);

    expect(app(ProviderConfigurationRepositoryContract::class)->configuration()->tokenEndpointAuthMethod)->toBe($method);
})->with([
    'spaces' => [' client_secret_post ', TokenEndpointAuthMethodEnum::ClientSecretPost],
    'unknown' => ['private_key_jwt', TokenEndpointAuthMethodEnum::ClientSecretBasic],
    'blank' => ['  ', TokenEndpointAuthMethodEnum::ClientSecretBasic],
]);

it('never shows the client secret in dumps, exports, logs or stack traces', function (): void {
    $configuration = new ProviderConfigurationData('https://idp.example.com', 'client', 'top-secret-value', 'https://app.example.com/callback', []);

    foreach (accidentalOutputsOf($configuration) as $output) {
        expect($output)->not->toContain('top-secret-value');
    }

    expect(accidentalOutputsOf($configuration)['print_r'])->toContain('https://idp.example.com')
        ->and($configuration->clientSecret())->toBe('top-secret-value')
        ->and($configuration->isPublicClient())->toBeFalse();
});

it('keeps the deprecated clientSecret property readable for this release candidate line', function (): void {
    $configuration = new ProviderConfigurationData('https://idp.example.com', 'client', 'top-secret-value', 'https://app.example.com/callback', []);
    $publicClient = new ProviderConfigurationData('https://idp.example.com', 'client', null, 'https://app.example.com/callback', []);
    $deprecations = [];
    set_error_handler(function (int $level, string $message) use (&$deprecations): bool {
        $deprecations[] = $message;

        return true;
    }, E_USER_DEPRECATED);

    try {
        $secret = $configuration->clientSecret;
        $publicSecret = $publicClient->clientSecret;
    } finally {
        restore_error_handler();
    }

    expect($secret)->toBe('top-secret-value')
        ->and($publicSecret)->toBeNull()
        ->and($deprecations)->toHaveCount(2)
        ->and($deprecations[0])->toContain('call clientSecret() instead')
        ->and(isset($configuration->clientSecret))->toBeTrue()
        ->and(isset($publicClient->clientSecret))->toBeFalse()
        ->and(fn () => $configuration->missing)->toThrow(LogicException::class, 'Undefined property');
});

it('refuses to serialize a configuration and refuses payloads that an older release cached', function (): void {
    // CI may run with the production default, which drops trace arguments and would hide a leak.
    ini_set('zend.exception_ignore_args', '0');
    $configuration = new ProviderConfigurationData('https://idp.example.com', 'client', 'top-secret-value', 'https://app.example.com/callback', []);
    $class = ProviderConfigurationData::class;
    $olderPayload = sprintf('O:%d:"%s":2:{s:6:"issuer";s:23:"https://idp.example.com";s:12:"clientSecret";s:16:"top-secret-value";}', strlen($class), $class);

    expect(fn () => serialize($configuration))->toThrow(LogicException::class, 'cannot be serialized');

    try {
        unserialize($olderPayload, ['allowed_classes' => [$class]]);
        $this->fail('The older payload was restored.');
    } catch (LogicException $exception) {
        $packageFrames = array_filter($exception->getTrace(), fn (array $frame): bool => ($frame['class'] ?? null) === $class);

        expect($exception->getMessage())->toContain('cannot be unserialized')->not->toContain('top-secret-value')
            ->and($packageFrames)->not->toBeEmpty()
            ->and(print_r($packageFrames, true))->not->toContain('top-secret-value');
    }
});

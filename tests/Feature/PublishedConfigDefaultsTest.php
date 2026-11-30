<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Config;
use Qiick\Oidc\Factories\OidcOutboundStackFactory;
use Qiick\Oidc\Laravel\OidcServiceProvider;

/*
 * An app that published config/oidc.php before a nested key existed still
 * gets the package default for it: Laravel's mergeConfigFrom() fills only
 * top-level keys, so the service provider merges the defaults into nested
 * arrays itself. Lists stay the app's own choice.
 */

beforeEach(function (): void {
    // A config published by an early beta: no http.connect_timeout, no
    // http.max_response_bytes, a partial mfa array.
    Config::set('oidc', [
        'enabled' => true,
        'issuer' => 'https://idp.example.com/realms/test',
        'client_id' => 'laravel-app',
        'scopes' => ['openid'],
        'http' => ['timeout_seconds' => 5],
        'mfa' => ['required' => true],
        'id_token' => ['algorithms' => ['RS384']],
        'roles' => ['map' => ['owner' => 'admin']],
    ]);

    // Boot the provider again, as the app does with that config.
    app()->register(OidcServiceProvider::class, force: true);
});

it('fills nested keys missing from a published config', function (): void {
    expect(config('oidc.http.timeout_seconds'))->toBe(5)
        ->and(config('oidc.http.connect_timeout_seconds'))->toBe(10)
        ->and(config('oidc.http.max_response_bytes'))->toBe(1_048_576)
        ->and(config('oidc.mfa.required'))->toBeTrue()
        ->and(config('oidc.mfa.trust_provider'))->toBeFalse()
        ->and(config('oidc.mfa.amr_values'))->toBe([])
        ->and(config('oidc.id_token.leeway_seconds'))->toBe(60)
        ->and(config('oidc.cache.jwks_ttl_seconds'))->toBe(3600)
        ->and(config('oidc.backchannel_logout.schedule'))->toBeTrue()
        ->and(config('oidc.backchannel_logout.rejected_requests_per_minute'))->toBe(600)
        ->and(config('oidc.backchannel_logout.max_retention_seconds'))->toBe(2_592_000);
});

it('keeps the app lists instead of merging them with the defaults', function (): void {
    expect(config('oidc.scopes'))->toBe(['openid'])
        ->and(config('oidc.id_token.algorithms'))->toBe(['RS384'])
        ->and(config('oidc.roles.map'))->toBe(['owner' => 'admin']);
});

it('builds the outbound stack from a published config without connect_timeout', function (): void {
    $httpLimits = app(OidcOutboundStackFactory::class)->make()->httpLimits;

    expect([$httpLimits->maxTimeoutSeconds, $httpLimits->maxConnectTimeoutSeconds, $httpLimits->totalDeadlineSeconds])->toBe([60, 30, 30]);
});

it('fills an empty published section while keeping explicitly empty lists and null overrides', function (): void {
    Config::set('oidc.http', []);
    Config::set('oidc.cache', ['store' => null]);
    Config::set('oidc.break_glass.roles', []);
    app()->register(OidcServiceProvider::class, force: true);

    expect(config('oidc.http.connect_timeout_seconds'))->toBe(10)
        ->and(config('oidc.cache.store'))->toBeNull()
        ->and(config('oidc.cache.jwks_ttl_seconds'))->toBe(3600)
        ->and(config('oidc.break_glass.roles'))->toBe([]);
});

it('fills missing nested keys from an older configuration cache', function (): void {
    app()->instance('config_loaded_from_cache', true);
    Config::set('oidc.http', ['timeout_seconds' => 7]);
    app()->register(OidcServiceProvider::class, force: true);

    expect(config('oidc.http.timeout_seconds'))->toBe(7)
        ->and(config('oidc.http.connect_timeout_seconds'))->toBe(10);
});

it('accepts configured zero, nullable values and replacement lists without normalising them at boot', function (): void {
    Config::set([
        'oidc.http.timeout_seconds' => 0,
        'oidc.http.max_response_bytes' => 1,
        'oidc.mfa.max_age' => '0',
        'oidc.backchannel_logout.revocation_ttl_seconds' => 0,
        'oidc.token_endpoint_auth_method' => ' client_secret_post ',
        'oidc.roles.map' => ['maintainer' => ['editor', 'viewer']],
        'oidc.routes.except' => [],
    ]);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class)
        ->and(config('oidc.http.timeout_seconds'))->toBe(0)
        ->and(config('oidc.mfa.max_age'))->toBe('0')
        ->and(config('oidc.post_logout_redirect_uri'))->toBeNull()
        ->and(config('oidc.roles.map'))->toBe(['maintainer' => ['editor', 'viewer']]);
});

it('keeps the published back-channel rate limit, including explicit opt-out', function (?int $rateLimit): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', $rateLimit);
    app()->register(OidcServiceProvider::class, force: true);

    expect(config('oidc.backchannel_logout.rejected_requests_per_minute'))->toBe($rateLimit);
})->with(['custom rate' => 120, 'off' => null]);

it('keeps null settings that fall back to an optional string default', function (): void {
    Config::set([
        'oidc.break_glass.query_parameter' => null,
        'oidc.roles.claim' => null,
        'oidc.routes.prefix' => null,
        'oidc.users.email_column' => null,
    ]);
    app()->register(OidcServiceProvider::class, force: true);

    expect(config('oidc.break_glass.query_parameter'))->toBeNull()
        ->and(config('oidc.roles.claim'))->toBeNull()
        ->and(config('oidc.routes.prefix'))->toBeNull()
        ->and(config('oidc.users.email_column'))->toBeNull();
});

it('names the key and expected type without printing the invalid value', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 'unexpected-rate');

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, 'oidc.backchannel_logout.rejected_requests_per_minute must be a non-negative integer or null.');
});

it('reports the full key when a present config value is invalid at boot', function (string $key, mixed $value): void {
    Config::set($key, $value);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, $key);
})->with([
    'scalar root' => ['oidc', false],
    'list as root' => ['oidc', ['enabled']],
    'scalar section' => ['oidc.http', 'not-an-array'],
    'list as section' => ['oidc.http', ['connect_timeout']],
    'null section' => ['oidc.cache', null],
    'wrong scalar type' => ['oidc.http.connect_timeout_seconds', 'fast'],
    'wrong boolean type' => ['oidc.provision_users', 'true'],
    'wrong string type' => ['oidc.home', false],
    'explicit null for a required key' => ['oidc.http.connect_timeout_seconds', null],
    'negative duration' => ['oidc.id_token.leeway_seconds', -1],
    'zero response cap' => ['oidc.http.max_response_bytes', 0],
    'zero maximum retention' => ['oidc.backchannel_logout.max_retention_seconds', 0],
    'invalid optional duration' => ['oidc.mfa.max_age', -1],
    'invalid optional TTL' => ['oidc.backchannel_logout.revocation_ttl_seconds', -1],
    'invalid optional string' => ['oidc.issuer', false],
    'invalid cache store type' => ['oidc.cache.store', 42],
    'invalid enum' => ['oidc.token_endpoint_auth_method', 'client_secret_typo'],
    'invalid signing algorithm' => ['oidc.id_token.algorithms', ['HS256']],
    'empty signing algorithms' => ['oidc.id_token.algorithms', []],
    'invalid list member' => ['oidc.scopes', ['openid', 1]],
    'invalid keyed list' => ['oidc.scopes', ['default' => 'openid']],
    'invalid role map' => ['oidc.roles.map', ['maintainer' => [42]]],
    'invalid role map type' => ['oidc.roles.map', 'maintainer'],
    'invalid role map key' => ['oidc.roles.map', ['maintainer']],
]);

it('stops the boot when a published config still sets a key removed in 1.0', function (string $removedKey, string $currentKey): void {
    Config::set("oidc.{$removedKey}", 1);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(
        InvalidArgumentException::class,
        "oidc.{$removedKey} was renamed to oidc.{$currentKey}; rename it in config/oidc.php (see UPGRADING.md).",
    );
})->with([
    ['jit', 'provision_users'],
    ['only', 'sso_only'],
    ['roles.organization', 'roles.organisation'],
    ['id_token.leeway', 'id_token.leeway_seconds'],
    ['cache.discovery_ttl', 'cache.discovery_ttl_seconds'],
    ['cache.jwks_ttl', 'cache.jwks_ttl_seconds'],
    ['cache.jwks_refetch_cooldown', 'cache.jwks_refetch_cooldown_seconds'],
    ['http.timeout', 'http.timeout_seconds'],
    ['http.connect_timeout', 'http.connect_timeout_seconds'],
    ['backchannel_logout.revocation_ttl', 'backchannel_logout.revocation_ttl_seconds'],
    ['backchannel_logout.rate_limit', 'backchannel_logout.rejected_requests_per_minute'],
]);

it('refuses a removed key set to null as well', function (): void {
    Config::set('oidc.only', null);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(InvalidArgumentException::class, 'oidc.only was renamed to oidc.sso_only');
});

it('stops the boot when a removed environment variable is still set', function (string $removedVariable, string $currentVariable, string $value): void {
    putenv("{$removedVariable}={$value}");

    try {
        expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(
            InvalidArgumentException::class,
            "The environment variable {$removedVariable} was renamed to {$currentVariable} and is no longer read; rename it (see UPGRADING.md).",
        );
    } finally {
        putenv($removedVariable);
    }
})->with([
    'sso-only on' => ['OIDC_ONLY', 'OIDC_SSO_ONLY', 'true'],
    'sso-only off' => ['OIDC_ONLY', 'OIDC_SSO_ONLY', 'false'],
    'provisioning, empty' => ['OIDC_JIT', 'OIDC_PROVISION_USERS', ''],
    'Laravel null token' => ['OIDC_ONLY', 'OIDC_SSO_ONLY', 'null'],
]);

it('stops the boot when the app\'s environment file still names a removed variable, as a cached config would miss it', function (): void {
    $environmentDirectory = sys_get_temp_dir().'/oidc-environment-'.bin2hex(random_bytes(4));
    mkdir($environmentDirectory);
    file_put_contents($environmentDirectory.'/.env', "APP_NAME=Test\nOIDC_JIT=(null)\n");
    $previousEnvironmentPath = app()->environmentPath();
    app()->useEnvironmentPath($environmentDirectory);

    try {
        expect(fn () => app()->register(OidcServiceProvider::class, force: true))
            ->toThrow(InvalidArgumentException::class, 'The environment variable OIDC_JIT was renamed to OIDC_PROVISION_USERS');
    } finally {
        app()->useEnvironmentPath($previousEnvironmentPath);
        unlink($environmentDirectory.'/.env');
        rmdir($environmentDirectory);
    }
});

it('finds a removed variable by name only, set to any value', function (array $environment, string $environmentFile, ?string $expectedVariable): void {
    $refusal = fn () => OidcServiceProvider::refuseRemovedEnvironmentVariables($environment, $environmentFile);

    if ($expectedVariable === null) {
        expect($refusal)->not->toThrow(InvalidArgumentException::class);

        return;
    }

    expect($refusal)->toThrow(InvalidArgumentException::class, "The environment variable {$expectedVariable} was renamed");
})->with([
    'process, null' => [['OIDC_ONLY' => null], '', 'OIDC_ONLY'],
    'process, empty' => [['OIDC_JIT' => ''], '', 'OIDC_JIT'],
    'file, plain' => [[], "OIDC_ONLY=true\n", 'OIDC_ONLY'],
    'file, exported and spaced' => [[], "A=1\n  export OIDC_JIT = (null)\n", 'OIDC_JIT'],
    'file, no value' => [[], 'OIDC_ONLY=', 'OIDC_ONLY'],
    'file, commented out' => [[], "# OIDC_ONLY=true\n", null],
    'longer names' => [['OIDC_ONLY_MODE' => '1', 'MY_OIDC_JIT' => '1'], "OIDC_ONLYX=1\nMY_OIDC_ONLY=1\nAPP_OIDC_JIT=1\n", null],
    'current names' => [['OIDC_SSO_ONLY' => 'true'], "OIDC_PROVISION_USERS=true\n", null],
]);

it('fails oidc:check in a fresh process while a removed environment variable is set', function (array $environment, int $expectedExitCode, string $expectedError): void {
    $process = proc_open(
        [PHP_BINARY, dirname(__DIR__).'/Fixtures/Console/run-oidc-check.php'],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        // An in-memory database: the skeleton's SQLite file is shared with tests/Concurrency.
        env_vars: [
            ...array_filter(getenv(), fn (string $name): bool => ! str_starts_with($name, 'OIDC_') && ! str_starts_with($name, 'DB_'), ARRAY_FILTER_USE_KEY),
            'DB_CONNECTION' => 'sqlite',
            'DB_DATABASE' => ':memory:',
            ...$environment,
        ],
    );
    expect($process)->toBeResource();
    stream_get_contents($pipes[1]);
    $errorOutput = (string) stream_get_contents($pipes[2]);

    expect(proc_close($process))->toBe($expectedExitCode)
        ->and(trim($errorOutput))->toBe($expectedError);
})->with([
    'removed name' => [['OIDC_ONLY' => 'true'], 1, 'The environment variable OIDC_ONLY was renamed to OIDC_SSO_ONLY and is no longer read; rename it (see UPGRADING.md).'],
    'current name' => [['OIDC_SSO_ONLY' => 'false'], 0, ''],
]);

it('boots when only the current environment variables are set', function (): void {
    putenv('OIDC_SSO_ONLY=true');

    try {
        $shippedDefaults = require dirname(__DIR__, 2).'/config/oidc.php';
    } finally {
        putenv('OIDC_SSO_ONLY');
    }

    expect($shippedDefaults['sso_only'])->toBeTrue();
});

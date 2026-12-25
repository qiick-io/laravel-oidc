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
    'negative timeout' => ['oidc.http.timeout_seconds', -1],
    'leeway that accepts long-expired tokens' => ['oidc.id_token.leeway_seconds', 301],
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

it('refuses a landing page outside the app at boot', function (string $key, string $value): void {
    Config::set($key, $value);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, "{$key} must be a path on this application");
})->with(['oidc.home', 'oidc.login_url', 'oidc.logout.redirect_to'])->with([
    'absolute' => 'https://evil.example/phish',
    'protocol-relative' => '//evil.example',
    'backslash' => '/\\evil.example',
    'tab dropped by browsers' => "/\t/evil.example",
    'trailing newline' => "/dashboard\n",
    'other scheme' => 'javascript:alert(1)',
    'no leading slash' => 'dashboard',
    'empty' => '',
]);

it('accepts the smallest and blank values of numeric settings at boot', function (string $key, mixed $value): void {
    Config::set($key, $value);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class);
})->with([
    'no clock leeway' => ['oidc.id_token.leeway_seconds', 0],
    'no maximum age' => ['oidc.mfa.max_age', '  '],
]);

it('names the allowed range of the clock leeway', function (): void {
    Config::set('oidc.id_token.leeway_seconds', 301);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, 'oidc.id_token.leeway_seconds must be an integer from 0 to 300.');
});

it('accepts landing pages inside the app and the largest leeway', function (): void {
    Config::set([
        'oidc.home' => '/dashboard?tab=a//b#top',
        'oidc.login_url' => '/',
        'oidc.logout.redirect_to' => '/accès/%20',
        'oidc.id_token.leeway_seconds' => 300,
    ]);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class);
});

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

it('stops the boot when a config still has oidc.remember, whatever its value', function (?bool $value): void {
    Config::set('oidc.remember', $value);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, 'oidc.remember was removed: an SSO login never sets the remember-me cookie. Delete the key from config/oidc.php (see UPGRADING.md).');
})->with(['on' => true, 'off' => false, 'null' => null]);

it('refuses a removed key set to null as well', function (): void {
    Config::set('oidc.only', null);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(InvalidArgumentException::class, 'oidc.only was renamed to oidc.sso_only');
});

it('stops the boot when a removed environment variable is still set', function (string $removedVariable, string $value): void {
    putenv("{$removedVariable}={$value}");

    try {
        expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(
            InvalidArgumentException::class,
            "The environment variable {$removedVariable} is no longer read: SSO switches are application settings (SsoSettingsContract); remove it (see UPGRADING.md).",
        );
    } finally {
        putenv($removedVariable);
    }
})->with([
    'beta sso-only on' => ['OIDC_ONLY', 'true'],
    'beta sso-only off' => ['OIDC_ONLY', 'false'],
    'beta provisioning, empty' => ['OIDC_JIT', ''],
    'Laravel null token' => ['OIDC_ONLY', 'null'],
    // Ignoring these would fail open, so they are refused like the beta names.
    'sso-only switch' => ['OIDC_SSO_ONLY', 'true'],
    'front-channel logout switch' => ['OIDC_FRONTCHANNEL_LOGOUT', 'true'],
]);

it('refuses a removed variable by name only, set to any value', function (string $variable, string $value, ?string $expectedVariable): void {
    putenv("{$variable}={$value}");

    try {
        $loadShippedDefaults = fn (): array => require dirname(__DIR__, 2).'/config/oidc.php';

        if ($expectedVariable === null) {
            expect($loadShippedDefaults())->toBeArray();

            return;
        }

        expect($loadShippedDefaults)->toThrow(InvalidArgumentException::class, "The environment variable {$expectedVariable} is no longer read");
    } finally {
        putenv($variable);
    }
})->with([
    'null token' => ['OIDC_ONLY', 'null', 'OIDC_ONLY'],
    'parenthesised null token' => ['OIDC_JIT', '(null)', 'OIDC_JIT'],
    'empty' => ['OIDC_JIT', '', 'OIDC_JIT'],
    'sso-only off' => ['OIDC_SSO_ONLY', 'false', 'OIDC_SSO_ONLY'],
    'longer name' => ['OIDC_ONLY_MODE', '1', null],
    'prefixed name' => ['MY_OIDC_JIT', '1', null],
    // Ignored and failing closed: SSO, provisioning and auto-linking stay off.
    'enabled switch' => ['OIDC_ENABLED', 'true', null],
    'provisioning switch' => ['OIDC_PROVISION_USERS', 'true', null],
    'auto-link switch' => ['OIDC_AUTO_LINK', 'true', null],
]);

it('refuses the old private-host environment switch during boot', function (): void {
    expect(config('oidc.http.allow_private_hosts'))->toBeFalse();
    putenv('OIDC_ALLOW_PRIVATE_HOSTS=true');

    try {
        expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(
            InvalidArgumentException::class,
            'Remove OIDC_ALLOW_PRIVATE_HOSTS and use oidc.http.allow_private_hosts in local development config',
        );
    } finally {
        putenv('OIDC_ALLOW_PRIVATE_HOSTS');
    }
});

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
    'removed name' => [['OIDC_SSO_ONLY' => 'true'], 1, 'The environment variable OIDC_SSO_ONLY is no longer read: SSO switches are application settings (SsoSettingsContract); remove it (see UPGRADING.md).'],
    'ignored switch' => [['OIDC_ENABLED' => 'true'], 0, ''],
]);

it('reads no environment variable for the SSO switches', function (): void {
    foreach (['OIDC_ENABLED', 'OIDC_PROVISION_USERS', 'OIDC_AUTO_LINK'] as $variable) {
        putenv("{$variable}=true");
    }

    try {
        $shippedDefaults = require dirname(__DIR__, 2).'/config/oidc.php';
    } finally {
        foreach (['OIDC_ENABLED', 'OIDC_PROVISION_USERS', 'OIDC_AUTO_LINK'] as $variable) {
            putenv($variable);
        }
    }

    expect($shippedDefaults['enabled'])->toBeFalse()
        ->and($shippedDefaults['provision_users'])->toBeFalse()
        ->and($shippedDefaults['auto_link'])->toBeFalse()
        ->and($shippedDefaults['sso_only'])->toBeFalse()
        ->and($shippedDefaults['frontchannel_logout']['enabled'])->toBeFalse();
});

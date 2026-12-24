<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migrator;
use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Listeners\RecordFortifySecondFactorListener;
use Qiick\Oidc\Services\DiscoveryService;
use Qiick\Oidc\Services\IdentityProviderHttpService;
use Qiick\Oidc\Services\JwtValidatorService;
use Qiick\Oidc\Services\OidcLoginService;
use Qiick\Oidc\Services\RoleMappingService;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Services\SsoOnlyModeService;
use Qiick\Oidc\Services\UserLinkingService;

it('merges the package defaults into the oidc config', function (): void {
    expect(config('oidc'))->toMatchArray([
        'enabled' => false,
        'issuer' => null,
        'client_id' => null,
        'client_secret' => null,
        'button_label' => null,
        'provision_users' => false,
        'auto_link' => false,
        'sso_only' => false,
    ]);
});

it('rejects a session lifetime above its configured revocation ceiling at boot when OIDC is enabled', function (int $maximumSeconds, int $sessionMinutes): void {
    config()->set('oidc.enabled', true);
    config()->set('oidc.backchannel_logout.max_retention_seconds', $maximumSeconds);
    config()->set('session.lifetime', $sessionMinutes);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))
        ->toThrow(InvalidArgumentException::class, 'session.lifetime exceeds oidc.backchannel_logout.max_retention_seconds');
})->with([
    'after the default 30 days' => [2_592_000, 43_201],
    'after a custom ceiling' => [10_800, 181],
    'ceiling shorter than the minimum session lifetime' => [59, 0],
    'overflowing minute value' => [2_592_000, PHP_INT_MAX],
]);

it('boots when the session lifetime exactly reaches the configured ceiling', function (int $maximumSeconds, int $sessionMinutes): void {
    config()->set('oidc.enabled', true);
    config()->set('oidc.backchannel_logout.max_retention_seconds', $maximumSeconds);
    config()->set('session.lifetime', $sessionMinutes);
    config()->set('oidc.backchannel_logout.revocation_ttl_seconds', 86_400);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class)
        ->and(builtWith(SessionRevocationService::class, 'revocationSeconds'))->toBe($maximumSeconds);
})->with(['one minute' => [60, 1], 'three hours' => [10_800, 180]]);

it('boots with a longer local session lifetime when OIDC is disabled', function (): void {
    config()->set('oidc.enabled', false);
    config()->set('oidc.backchannel_logout.max_retention_seconds', 10_800);
    config()->set('session.lifetime', 181);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class);
});

it('refuses a host setting it cannot work with at boot when OIDC is enabled', function (string $key, mixed $value, string $message): void {
    config()->set('oidc.enabled', true);
    config()->set($key, $value);

    expect(fn () => app()->register(OidcServiceProvider::class, force: true))->toThrow(InvalidArgumentException::class, $message);
})->with('unusable host settings');

it('reports an unusable host setting in oidc:check and keeps other pages working while OIDC is off', function (string $key, mixed $value, string $message): void {
    config()->set('oidc.enabled', false);
    config()->set($key, $value);
    app()->register(OidcServiceProvider::class, force: true);
    Route::middleware(EnsureOidcSessionIsActiveMiddleware::class)->get('/plain-page', fn (): string => 'ok');

    $this->artisan('oidc:check')->expectsOutputToContain($message)->assertFailed()->run();
    $this->get('/plain-page')->assertOk();
})->with('unusable host settings');

dataset('unusable host settings', [
    'a lifetime that is not a number' => ['session.lifetime', 'two hours', 'session.lifetime must be a whole number of minutes.'],
    'no lifetime' => ['session.lifetime', null, 'session.lifetime must be a whole number of minutes.'],
    'an undefined OIDC store' => ['oidc.cache.store', 'undefined-store', 'oidc.cache.store must name a store that config/cache.php defines.'],
    'an undefined default store' => ['cache.default', 'undefined-store', 'cache.default must name a store that config/cache.php defines.'],
]);

it('boots with every cache store name Laravel can build', function (?string $storeName): void {
    config()->set(['oidc.enabled' => true, 'oidc.cache.store' => $storeName]);

    expect(app()->register(OidcServiceProvider::class, force: true))->toBeInstanceOf(OidcServiceProvider::class);
})->with(['the default' => null, 'blank' => ' ', 'padded' => ' array ', 'the null store' => 'null']);

it('reads a session lifetime that arrives from the environment as a digit string', function (): void {
    config()->set(['oidc.enabled' => true, 'session.lifetime' => '180']);
    app()->register(OidcServiceProvider::class, force: true);

    expect(builtWith(SessionRevocationService::class, 'revocationSeconds'))->toBe(10_800);
});

it('lets an app publish the config file', function (): void {
    // A directory of its own: a file left in the shared Testbench app would break every later test process.
    $configPath = sys_get_temp_dir().'/oidc-config-'.bin2hex(random_bytes(4));
    app()->useConfigPath($configPath);
    app()->register(OidcServiceProvider::class, force: true);

    try {
        $this->artisan('vendor:publish', ['--tag' => 'oidc-config', '--force' => true])->assertSuccessful()->run();

        expect("{$configPath}/oidc.php")->toBeFile()
            ->and(file_get_contents("{$configPath}/oidc.php"))->toBe(file_get_contents(__DIR__.'/../../config/oidc.php'));
    } finally {
        app('files')->deleteDirectory($configPath);
    }
});

/**
 * Reads a private constructor property of a service the container built, to
 * check how the provider translated config into constructor arguments.
 */
function builtWith(string $serviceClass, string $property): mixed
{
    return (fn (): mixed => $this->{$property})->call(app($serviceClass));
}

it('wires the IdP HTTP limits from config and keeps the response cap at one byte or more', function (): void {
    config()->set('oidc.http.timeout_seconds', 7);
    config()->set('oidc.http.connect_timeout_seconds', 3);
    config()->set('oidc.http.max_response_bytes', 0);

    expect(builtWith(IdentityProviderHttpService::class, 'timeoutSeconds'))->toBe(7)
        ->and(builtWith(IdentityProviderHttpService::class, 'connectTimeoutSeconds'))->toBe(3)
        ->and(builtWith(IdentityProviderHttpService::class, 'maxResponseBytes'))->toBe(1);

    config()->set('oidc.http.max_response_bytes', 2_000_000);

    expect(builtWith(IdentityProviderHttpService::class, 'maxResponseBytes'))->toBe(2_000_000);
});

it('wires the cache lifetimes and the clock leeway from config', function (): void {
    config()->set('oidc.cache.discovery_ttl_seconds', 11);
    config()->set('oidc.id_token.leeway_seconds', 5);

    expect(builtWith(DiscoveryService::class, 'cacheSeconds'))->toBe(11)
        ->and(builtWith(JwtValidatorService::class, 'leewaySeconds'))->toBe(5);
});

it('reads an optional string setting trimmed, and its default when it is blank', function (string $key, mixed $value, string $serviceClass, string $property, ?string $expected): void {
    config()->set($key, $value);

    expect(builtWith($serviceClass, $property))->toBe($expected);
})->with([
    'padded value' => ['oidc.http.discovery_base', ' https://idp.internal ', DiscoveryService::class, 'discoveryBase', 'https://idp.internal'],
    'blank value' => ['oidc.http.discovery_base', '  ', DiscoveryService::class, 'discoveryBase', null],
    'own email column' => ['oidc.users.email_column', 'work_email', UserLinkingService::class, 'emailColumn', 'work_email'],
    'default email column' => ['oidc.users.email_column', null, UserLinkingService::class, 'emailColumn', 'email'],
    'own break-glass parameter' => ['oidc.break_glass.query_parameter', 'emergency', SsoOnlyModeService::class, 'breakGlassQueryParameter', 'emergency'],
    'default break-glass parameter' => ['oidc.break_glass.query_parameter', null, SsoOnlyModeService::class, 'breakGlassQueryParameter', 'local'],
    'own login guard' => ['auth.defaults.guard', 'admin', OidcLoginService::class, 'guardName', 'admin'],
    'own Fortify guard' => ['fortify.guard', 'admin', RecordFortifySecondFactorListener::class, 'fortifyGuard', 'admin'],
]);

it('registers its console commands', function (): void {
    expect(array_keys(Artisan::all()))
        ->toContain('oidc:check', 'oidc:configure', 'oidc:import-legacy-subjects', 'oidc:prune-logout-revocations');
});

it('registers no routes when oidc.routes.enabled is off', function (): void {
    Route::setRoutes(new RouteCollection);
    config()->set('oidc.routes.enabled', false);
    app()->register(OidcServiceProvider::class, force: true);

    expect(Route::getRoutes()->getRoutes())->toBe([]);

    config()->set('oidc.routes.enabled', true);
    app()->register(OidcServiceProvider::class, force: true);

    expect(Route::getRoutes()->getRoutes())->not->toBe([]);
});

it('keeps only the string entries of the configured lists, as lists', function (): void {
    config()->set('oidc.id_token.algorithms', ['RS256', 5, 'ES256']);

    expect(builtWith(JwtValidatorService::class, 'allowedAlgorithms'))->toBe(['RS256', 'ES256']);
});

it('normalises the role map to string IdP roles with a list of string app roles', function (): void {
    config()->set('oidc.roles.map', [
        'owner' => 'admin',
        'member' => ['editor', 7, 'viewer'],
        'nobody' => [],
        'numbers' => [1, 2],
        '1001' => 'admin',
        0 => 'forgotten-key',
    ]);

    expect(builtWith(RoleMappingService::class, 'roleMap'))->toBe([
        'owner' => ['admin'],
        'member' => ['editor', 'viewer'],
        '1001' => ['admin'],
    ]);
});

it('keeps revocations for the longer of the configured lifetime and the session lifetime', function (): void {
    config()->set('session.lifetime', 2);
    config()->set('oidc.backchannel_logout.revocation_ttl_seconds', 600);

    expect(builtWith(SessionRevocationService::class, 'revocationSeconds'))->toBe(600);

    config()->set('oidc.backchannel_logout.revocation_ttl_seconds', 60);

    expect(builtWith(SessionRevocationService::class, 'revocationSeconds'))->toBe(120);
});

it('loads the package migrations unless oidc.migrations.load is off', function (bool $isLoaded): void {
    // A resolved migrator with no paths: the provider adds its path right away, or not at all.
    $migrator = new Migrator(app('migration.repository'), app('db'), app('files'), app('events'));
    app()->instance('migrator', $migrator);
    $packageMigrations = realpath(__DIR__.'/../../database/migrations');
    config()->set('oidc.migrations.load', $isLoaded);

    app()->register(OidcServiceProvider::class, force: true);

    expect(in_array($packageMigrations, array_map(realpath(...), $migrator->paths()), true))->toBe($isLoaded);
})->with(['on' => true, 'off' => false]);

it('publishes migrations that an installed app has already run', function (): void {
    $files = app('files');
    $databasePath = sys_get_temp_dir().'/oidc-publish-'.bin2hex(random_bytes(4));
    app()->useDatabasePath($databasePath);
    app()->register(OidcServiceProvider::class, force: true);

    try {
        $this->artisan('vendor:publish', ['--tag' => 'oidc-migrations'])->assertSuccessful()->run();

        expect(array_map(fn (SplFileInfo $file): string => $file->getFilename(), $files->files("{$databasePath}/migrations", hidden: true)))
            ->toBe(array_map(basename(...), glob(__DIR__.'/../../database/migrations/*.php')));

        $this->artisan('migrate', ['--path' => "{$databasePath}/migrations", '--realpath' => true])
            ->expectsOutputToContain('Nothing to migrate')
            ->assertSuccessful()->run();
    } finally {
        $files->deleteDirectory($databasePath);
    }
});

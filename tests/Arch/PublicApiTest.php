<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Session\Session;
use Illuminate\Routing\Route;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Route as RouteFacade;
use Qiick\Oidc\Data\SsoSessionIdentityData;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;
use Qiick\Oidc\Services\StepUpAuthenticationService;
use Qiick\Oidc\Testing\FakeIdentityProvider;
use Qiick\Oidc\Tests\Support\PackageTestCase;
use Qiick\Outbound\Contracts\HostResolverContract;

pest()->extend(PackageTestCase::class);

/**
 * docs/public-api.md freezes the public API at 1.0: every class in src/ is
 * either named in the class inventory (by its relative name or a pattern such as
 * `Console\*Command`) or marked @internal, so a new class has to be placed
 * on one side on purpose.
 */
it('names every class in the public API list or marks it internal', function (): void {
    $publicApi = (string) file_get_contents(__DIR__.'/../../docs/public-api.md');
    preg_match('/^## Classes\R(.*?)(?=^## |\z)/ms', $publicApi, $sections);
    preg_match_all('/^\| ([^|\r\n]+) \|/m', $sections[1] ?? '', $classCells);
    preg_match_all('/`([^`]+)`/', implode("\n", $classCells[1]), $classEntries);
    $listedPatterns = array_map(
        fn (string $entry): string => '/^'.str_replace('\\*', '[A-Za-z0-9_]+', preg_quote($entry, '/')).'$/',
        $classEntries[1],
    );
    $sourceDirectory = (string) realpath(__DIR__.'/../../src');
    $unclassifiedClasses = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($sourceDirectory, FilesystemIterator::SKIP_DOTS)) as $sourceFile) {
        $relativeName = str_replace(['/', '.php'], ['\\', ''], substr($sourceFile->getPathname(), strlen($sourceDirectory) + 1));
        $isInternal = str_contains((string) file_get_contents($sourceFile->getPathname()), '@internal Not part of the public API');
        $isListed = array_filter($listedPatterns, fn (string $pattern): bool => preg_match($pattern, $relativeName) === 1) !== [];

        if (! $isInternal && ! $isListed) {
            $unclassifiedClasses[] = $relativeName;
        }
    }

    expect($unclassifiedClasses)->toBe([]);
});

it('preserves the public SSO session inspection signatures', function (): void {
    foreach ([
        'hasPendingSsoSession' => 'bool',
        'hasSsoSessionState' => 'bool',
        'ssoSessionIdentity' => '?'.SsoSessionIdentityData::class,
    ] as $methodName => $returnType) {
        $method = new ReflectionMethod(StepUpAuthenticationService::class, $methodName);

        expect($method->isPublic())->toBeTrue()
            ->and($method->isStatic())->toBeFalse()
            ->and((string) $method->getReturnType())->toBe($returnType)
            ->and(array_map(
                static fn (ReflectionParameter $parameter): string => $parameter->getType().' $'.$parameter->getName(),
                $method->getParameters(),
            ))->toBe([Session::class.' $session']);
    }

    $identity = new ReflectionClass(SsoSessionIdentityData::class);
    $properties = [];

    foreach ($identity->getProperties(ReflectionProperty::IS_PUBLIC) as $property) {
        $properties[$property->getName()] = (string) $property->getType();
    }

    expect($identity->isReadOnly())->toBeTrue()
        ->and($properties)->toBe([
            'issuer' => 'string',
            'subject' => 'string',
            'authenticatedAt' => 'int',
            'authTime' => '?int',
        ]);
});

it('preserves the public pending SSO identity promotion signature', function (): void {
    $method = new ReflectionMethod(SsoLoginAuthorizationService::class, 'hasPromotedPendingSsoIdentity');

    expect($method->isPublic())->toBeTrue()
        ->and($method->isStatic())->toBeFalse()
        ->and((string) $method->getReturnType())->toBe('bool')
        ->and(array_map(
            static fn (ReflectionParameter $parameter): string => $parameter->getType().' $'.$parameter->getName(),
            $method->getParameters(),
        ))->toBe(['string $guard', Authenticatable::class.' $user']);
});

it('preserves the optional named host resolver on the fake identity provider', function (): void {
    $parameter = new ReflectionParameter([FakeIdentityProvider::class, 'fake'], 'hostResolver');

    expect((string) $parameter->getType())->toBe('?'.HostResolverContract::class)
        ->and($parameter->isOptional())->toBeTrue()
        ->and($parameter->getDefaultValue())->toBeNull();
});

it('lists every shipped config key and environment variable in the public API', function (): void {
    $publicApi = (string) file_get_contents(__DIR__.'/../../docs/public-api.md');
    $configPath = __DIR__.'/../../config/oidc.php';
    $configuration = require $configPath;
    $leafKeys = array_keys(Arr::dot($configuration));
    // A list such as scopes is one public key. Its default entries are values.
    $settingKeys = array_unique(preg_replace('/\.\d+(?:\..*)?$/', '', $leafKeys) ?? []);
    preg_match_all("/\benv\('([^']+)'/", (string) file_get_contents($configPath), $matches);

    expect($settingKeys)->not->toBeEmpty()
        ->and($matches[1])->not->toBeEmpty();

    foreach ([...$settingKeys, ...$matches[1]] as $name) {
        expect($publicApi)->toContain("`{$name}`");
    }
});

it('lists the method and default URI of every package route in the public API', function (): void {
    $publicApi = (string) file_get_contents(__DIR__.'/../../docs/public-api.md');
    $routes = collect(RouteFacade::getRoutes()->getRoutes())
        ->filter(fn (Route $route): bool => str_starts_with($route->getName() ?? '', 'oidc.'));

    expect($routes)->not->toBeEmpty();

    foreach ($routes as $route) {
        foreach (array_diff($route->methods(), ['HEAD']) as $method) {
            expect($publicApi)->toContain("| `{$route->getName()}` | `{$method}` | `/{$route->uri()}` |");
        }
    }
});

<?php

declare(strict_types=1);

use Illuminate\Contracts\Session\Session;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Testing\TestResponse;
use Monolog\Formatter\JsonFormatter;
use Monolog\Level;
use Monolog\LogRecord;
use Orchestra\Testbench\TestCase;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\AuthorizationCodeFlowService;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Testing\FakeIdentityProvider;
use Qiick\Oidc\Tests\Support\ConcurrencyTestCase;
use Qiick\Oidc\Tests\Support\PackageTestCase;
use Qiick\Oidc\Tests\Support\User;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;

require __DIR__.'/mutant-process.php';

pest()->extend(PackageTestCase::class)->in('Feature', 'Unit', 'Integration', 'Erasure');
pest()->extend(ConcurrencyTestCase::class)->in('Concurrency');

pest()->in('Feature', 'Unit', 'Concurrency', 'Erasure')->beforeEach(function (): void {
    Http::preventStrayRequests();
    Process::preventStrayProcesses();
});

// Both commands reach oidc:configure. A mutant can bypass its --write-env
// guard, so each test needs a file that later Testbench processes cannot load.
pest()->in('Feature/CheckOidcSchemaTest.php', 'Feature/ConfigureCommandTest.php')
    ->beforeEach(function (): void {
        $this->environmentDirectory = sys_get_temp_dir().'/oidc-configure-'.bin2hex(random_bytes(4));
        mkdir($this->environmentDirectory);
        app()->useEnvironmentPath($this->environmentDirectory);
    })
    ->afterEach(function (): void {
        @unlink($this->environmentDirectory.'/.env');
        rmdir($this->environmentDirectory);
    });

/**
 * A request on the app with the given session, as the browser would send it.
 */
function browserRequest(string $url, Session $session): Request
{
    $request = Request::create($url);
    $request->setLaravelSession($session);

    return $request;
}

/**
 * A fresh session per call, like a separate browser.
 */
function browserSession(): Session
{
    $session = new Store('laravel_session', new ArraySessionHandler(10));
    $session->start();

    return $session;
}

/**
 * Starts a login and returns the authorization URL the browser is sent to.
 *
 * @param  array<string, string>  $additionalParameters
 */
function startLogin(Session $session, array $additionalParameters = []): string
{
    return (string) app(AuthorizationCodeFlowService::class)
        ->redirect(browserRequest('http://localhost/auth/oidc/redirect', $session), $additionalParameters)
        ->getTargetUrl();
}

/**
 * Runs the whole flow against the fake IdP and returns the identity.
 *
 * @param  array<string, mixed>  $claims  id_token claim overrides
 */
function completeLogin(FakeIdentityProvider $identityProvider, array $claims = []): AuthenticatedIdentityData
{
    $session = browserSession();
    $callbackUrl = $identityProvider->authorize(startLogin($session), $claims);

    return app(AuthorizationCodeFlowService::class)->handleCallback(browserRequest($callbackUrl, $session));
}

/**
 * Promotes the identity parked for this user on the web guard, as an allowed login does.
 */
function promoteParkedIdentity(Session $session, int|string $userId): void
{
    $identitySession = app(IdentitySessionService::class);
    $pendingIdentity = $identitySession->pullPending($session, $userId, 'web');

    if ($pendingIdentity !== null) {
        $identitySession->promote($session, $pendingIdentity);
    }
}

/**
 * A session holding the SSO identity of a completed login, as after the callback.
 */
function sessionAfterSsoLogin(FakeIdentityProvider $identityProvider): Session
{
    $session = browserSession();
    $callbackUrl = $identityProvider->authorize(startLogin($session));
    $identity = app(AuthorizationCodeFlowService::class)->handleCallback(browserRequest($callbackUrl, $session));
    app(IdentitySessionService::class)->remember($session, $identity);

    return $session;
}

/**
 * @return array<string, string>
 */
function queryParameters(string $url): array
{
    parse_str((string) parse_url($url, PHP_URL_QUERY), $parameters);

    /** @var array<string, string> $parameters */
    return $parameters;
}

/**
 * Clicks the SSO button, logs in at the fake IdP and follows the callback.
 *
 * @param  array<string, mixed>  $claims
 */
function ssoLogin(PackageTestCase $testCase, FakeIdentityProvider $identityProvider, array $claims = []): TestResponse
{
    $authorizationUrl = (string) $testCase->get('/auth/oidc/redirect')->assertRedirect()->headers->get('Location');

    return $testCase->get($identityProvider->authorize($authorizationUrl, $claims));
}

function localUser(string $email = 'ada@example.com', array $attributes = []): User
{
    return User::query()->forceCreate(['name' => 'Ada', 'email' => $email, 'email_verified_at' => now(), 'password' => 'not-used', ...$attributes]);
}

function linkIdentity(User $user, string $subject = 'fake-subject-1', string $issuer = 'https://idp.example.com/realms/test'): UserIdentity
{
    return UserIdentity::query()->create(['user_id' => $user->id, 'issuer' => $issuer, 'subject' => $subject]);
}

/**
 * @param  array<string, mixed>  $configOverrides
 */
function fakeProvider(array $configOverrides = []): FakeIdentityProvider
{
    return FakeIdentityProvider::fake(configOverrides: $configOverrides);
}

function assertRefused(TestResponse $response, LoginRefusalReasonEnum $reason): void
{
    $response->assertRedirect('/login')->assertSessionHasErrors(['email' => $reason->message()]);
    expect(auth()->check())->toBeFalse();
}

/**
 * Session data holding $identity as IdentitySessionService stores it, for
 * tests that start from an SSO session without going through the login.
 *
 * @return array<string, mixed>
 */
function storedSsoSession(IdentitySessionData $identity): array
{
    return [IdentitySessionService::SESSION_KEY => $identity->toArray()];
}

/**
 * Every way a secret can leave a data object by accident: dumps, exports, casts, logs and stack traces.
 *
 * @return array<string, string>
 */
function accidentalOutputsOf(object $value): array
{
    ob_start();
    var_dump($value);
    $nativeDump = (string) ob_get_clean();
    $trace = '';
    // CI may run with the production default, which drops trace arguments and would hide a leak.
    ini_set('zend.exception_ignore_args', '0');

    try {
        (static function (object $argument): never {
            throw new RuntimeException('boom');
        })($value);
    } catch (RuntimeException $exception) {
        $trace = $exception->getTraceAsString().print_r($exception->getTrace(), true);
    }

    return [
        'var_dump' => $nativeDump,
        'print_r' => print_r($value, true),
        'var_export' => var_export($value, true),
        'array cast' => print_r((array) $value, true),
        'dump' => (string) (new CliDumper)->dump((new VarCloner)->cloneVar($value), true),
        'json' => (string) json_encode($value),
        'log' => (new JsonFormatter)->format(new LogRecord(new DateTimeImmutable, 'test', Level::Warning, 'Context', ['value' => $value])),
        'trace' => $trace,
    ];
}

/**
 * The internal page size of a class, so a test can seed one row past a page.
 * With Builder::class and 'lazyById', Laravel's default page size.
 */
function pageSizeOf(string $class, string $constant): int
{
    $pageSize = method_exists($class, $constant)
        ? (new ReflectionMethod($class, $constant))->getParameters()[0]->getDefaultValue()
        : (new ReflectionClassConstant($class, $constant))->getValue();

    return is_int($pageSize) ? $pageSize : throw new LogicException("{$class}::{$constant} is not an integer.");
}

/**
 * Records every statement of the callback and returns the reads of the given
 * tables that are neither a bounded page (LIMIT) nor an aggregate (MAX, COUNT).
 *
 * @param  list<string>  $tables
 * @return list<string>
 */
function unboundedReadsOf(array $tables, Closure $callback): array
{
    $statements = [];
    DB::listen(function (QueryExecuted $query) use (&$statements): void {
        $statements[] = strtolower($query->sql);
    });
    $callback();

    return array_values(array_filter($statements, fn (string $statement): bool => str_starts_with(ltrim($statement), 'select')
        && array_filter($tables, fn (string $table): bool => preg_match('/from ["`]?'.preg_quote($table, '/').'["`]?/', $statement) === 1) !== []
        && ! str_contains($statement, ' limit ')
        && preg_match('/^select (max|count)\(/', ltrim($statement)) !== 1));
}

/**
 * Inserts users in bulk: a page-boundary test needs more rows than Eloquent creates quickly.
 *
 * @param  array<string, mixed>  $attributes
 */
function seedUsers(int $count, array $attributes = []): void
{
    $users = array_map(fn (int $index): array => ['name' => "User {$index}", 'email' => "user-{$index}@example.test", 'password' => 'not-used', ...$attributes], range(1, $count));

    foreach (array_chunk($users, 200) as $userChunk) {
        DB::table('users')->insert($userChunk);
    }
}

/**
 * Gives a user model a global scope that joins a table with its own `id` column and
 * orders by something else, as host apps do (tenancy, profiles). It is removed when
 * the test's application is destroyed.
 *
 * @param  class-string<Model>  $userModel
 */
function addJoiningAndOrderingScope(TestCase $testCase, string $userModel): void
{
    $userModel::addGlobalScope('oidc-test-join', function (Builder $query): void {
        $table = $query->getModel()->getTable();
        $query->join("{$table} as joined_users", 'joined_users.id', '=', "{$table}.id")
            ->select("{$table}.*")
            ->reorder()
            ->orderByDesc("{$table}.email");
    });
    $testCase->beforeApplicationDestroyed(fn () => Model::clearBootedModels());
}

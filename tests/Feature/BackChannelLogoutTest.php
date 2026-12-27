<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Services\BackChannelLogoutService;
use Qiick\Oidc\Testing\FakeIdentityProvider;
use Tests\TestCase;

beforeEach(function (): void {
    $this->identityProvider = FakeIdentityProvider::fake();

    Route::middleware('web')->get('/probe', fn () => auth()->check() ? 'signed-in' : 'guest');
    // A route behind `auth`: this is where the middleware priority list matters, because `auth`
    // is in that list and the package's session check has to be ordered ahead of it. The `/probe`
    // route above cannot catch an ordering bug, since `web` alone is never reordered.
    Route::middleware(['web', 'auth'])->get('/guarded', fn () => 'reached the controller');
    // `auth` redirects guests to the `login` route, which the package's test app does not define.
    Route::middleware('web')->get('/login', fn () => 'login')->name('login');
});

/**
 * @param  array<string, mixed>  $overrides
 */
function postLogoutToken(TestCase|Orchestra\Testbench\TestCase $testCase, FakeIdentityProvider $identityProvider, array $overrides = []): TestResponse
{
    return $testCase->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $identityProvider->sign($identityProvider->logoutTokenClaims($overrides), ['typ' => 'logout+jwt']),
    ]);
}

/**
 * Session data of a user who signed in through SSO at the given time.
 *
 * @return array<string, mixed>
 */
function ssoSession(?string $sessionId = 'fake-session-1', string $subject = 'fake-subject-1', ?int $authenticatedAt = null): array
{
    return storedSsoSession(new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: $subject,
        sessionId: $sessionId,
        idToken: 'header.payload.signature',
        authenticatedAt: $authenticatedAt ?? Date::now()->getTimestamp(),
    ));
}

it('accepts a valid logout_token without session or CSRF token', function (): void {
    postLogoutToken($this, $this->identityProvider)
        ->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private');
});

it('rate limits only rejected back-channel requests and allows a valid token on the same IP', function (): void {
    $this->freezeSecond();
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 2);
    Log::spy();
    $this->post('/auth/oidc/backchannel-logout')->assertBadRequest();
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => 'invalid'])->assertBadRequest();
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => 'also-invalid'])->assertTooManyRequests()
        ->assertHeader('Retry-After', '60')
        ->assertHeader('RateLimit-Policy', '"oidc-backchannel-logout";q=2;w=60')
        ->assertHeader('RateLimit', '"oidc-backchannel-logout";a=0;w=60')
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertExactJson(['error' => 'too_many_requests']);
    expect(OidcLogoutRevocation::query()->count())->toBe(0);
    Log::shouldHaveReceived('warning')->once();

    // Over the limit a valid token still passes, but only with what is cached: no request to the IdP.
    postLogoutToken($this, $this->identityProvider)->assertTooManyRequests();
    Http::assertNothingSent();
    $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.30']);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'warms-the-cache'])->assertOk();
    $this->withServerVariables(['REMOTE_ADDR' => '127.0.0.1']);
    postLogoutToken($this, $this->identityProvider)->assertOk();

    $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.20']);
    $this->post('/auth/oidc/backchannel-logout')->assertBadRequest();
});

it('keeps separate rejection budgets for clients behind a trusted proxy', function (): void {
    Config::set('trustedproxy.proxies', ['192.0.2.10']);
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 1);
    $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.10']);

    $this->post('/auth/oidc/backchannel-logout', headers: ['X-Forwarded-For' => '198.51.100.10'])->assertBadRequest();
    $this->post('/auth/oidc/backchannel-logout', headers: ['X-Forwarded-For' => '198.51.100.11'])->assertBadRequest();
    $this->post('/auth/oidc/backchannel-logout', headers: ['X-Forwarded-For' => '198.51.100.10'])->assertTooManyRequests();
});

it('accepts an IdP burst of 100 valid back-channel tokens within one minute', function (): void {
    $this->freezeTime();

    for ($notification = 1; $notification <= 100; $notification++) {
        postLogoutToken($this, $this->identityProvider, ['jti' => 'burst-'.$notification])->assertOk();
    }

    expect(OidcLogoutRevocation::query()->count())->toBe(100);
});

it('disables back-channel rejection rate limiting when the limit is null', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', null);
    $this->freezeTime();

    for ($attempt = 0; $attempt < 61; $attempt++) {
        $this->post('/auth/oidc/backchannel-logout')->assertBadRequest();
    }
});

it('ends the local session created by the logged-out IdP session on its next request', function (): void {
    postLogoutToken($this, $this->identityProvider, ['sid' => 'fake-session-1'])->assertOk();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('fake-session-1'))
        ->get('/probe')
        ->assertSeeText('guest');
});

it('leaves other IdP sessions and local logins alone', function (array $sessionData): void {
    postLogoutToken($this, $this->identityProvider, ['sid' => 'fake-session-1'])->assertOk();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession($sessionData)
        ->get('/probe')
        ->assertSeeText('signed-in');
})->with([
    'other IdP session of the same user' => fn () => ssoSession('another-session'),
    'local login' => fn () => [],
]);

it('ends every session of the user created before a sub-only logout', function (): void {
    $loggedInBefore = Date::now()->getTimestamp() - 60;
    postLogoutToken($this, $this->identityProvider, ['sid' => null])->assertOk();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('any-session', authenticatedAt: $loggedInBefore))
        ->get('/probe')
        ->assertSeeText('guest');

    Date::setTestNow(Date::now()->addMinute());

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('new-session'))
        ->get('/probe')
        ->assertSeeText('signed-in');
});

it('refuses invalid logout tokens with 400', function (array $overrides): void {
    postLogoutToken($this, $this->identityProvider, $overrides)
        ->assertStatus(400)
        ->assertJson(['error' => 'invalid_request'])
        ->assertHeader('Cache-Control', 'no-store, private');
})->with([
    'no events' => [['events' => null]],
    'other event' => [['events' => ['https://example.com/other-event' => new stdClass]]],
    'nonce present (an id_token)' => [['nonce' => 'abc']],
    'neither sub nor sid' => [['sub' => null, 'sid' => null]],
    'empty sub and no sid' => [['sub' => '', 'sid' => null]],
    'sub with a trailing space' => [['sub' => 'fake-subject-1 ']],
    'sub with a leading space' => [['sub' => ' fake-subject-1']],
    'no jti' => [['jti' => null]],
    'other audience' => [['aud' => 'other-app']],
    'audience as an object' => [['aud' => ['client' => 'laravel-app']]],
    'audience as an object with a numeric key' => [['aud' => (object) ['0' => 'laravel-app']]],
    'other issuer' => [['iss' => 'https://evil.example.com']],
    'expired' => [['iat' => 1, 'exp' => 2]],
]);

it('accepts the logout+jwt type case-insensitively and with the application/ prefix', function (string $type): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), ['typ' => $type]),
    ])->assertOk();
})->with(['Logout+JWT', 'application/logout+jwt', 'Application/Logout+Jwt']);

/**
 * @return array<string, mixed>
 */
function jwtHeader(string $token): array
{
    return (array) json_decode(JWT::urlsafeB64Decode(explode('.', $token)[0]), true);
}

it('ends the local session for a valid logout_token whose header has no typ member', function (): void {
    $logoutToken = $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), isTypeOmitted: true);
    expect(jwtHeader($logoutToken))->not->toHaveKey('typ');

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();

    expect(OidcLogoutRevocation::query()->count())->toBe(1);

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession())
        ->get('/probe')
        ->assertSeeText('guest');
});

it('enforces the logout event and nonce checks when typ is absent', function (array $overrides, string $reason): void {
    $claims = $this->identityProvider->logoutTokenClaims($overrides);
    $logoutToken = $this->identityProvider->sign($claims, isTypeOmitted: true);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertBadRequest()
        ->assertJson(['error_description' => $reason]);
    expect(OidcLogoutRevocation::query()->count())->toBe(0);
})->with([
    'no logout event' => [['events' => null], 'logout_token has no back-channel logout event.'],
    'nonce present' => [['nonce' => 'login-nonce'], 'logout_token must not contain [nonce].'],
]);

it('refuses a logout_token whose logout event value is not a JSON object', function (mixed $value): void {
    postLogoutToken($this, $this->identityProvider, ['events' => [BackChannelLogoutService::LOGOUT_EVENT => $value]])
        ->assertStatus(400)
        ->assertJson(['error_description' => 'logout_token has no back-channel logout event.']);

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
})->with(['empty array' => [[]], 'list' => [['a']], 'string' => ['x'], 'true' => [true]]);

it('accepts a logout event whose value is an object with members, next to other events', function (): void {
    postLogoutToken($this, $this->identityProvider, ['events' => [
        BackChannelLogoutService::LOGOUT_EVENT => (object) ['note' => 'kept'],
        'https://example.com/other-event' => [],
    ]])->assertOk();
});

it('refuses a logout_token whose typ names another kind of JWT or is malformed', function (array $header): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), $header),
    ])->assertStatus(400);

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
})->with([
    'JWT' => [['typ' => 'JWT']],
    'null' => [['typ' => null]],
    'at+jwt' => [['typ' => 'at+jwt']],
    'application/at+jwt' => [['typ' => 'application/at+jwt']],
    'empty' => [['typ' => '']],
    'suffixed' => [['typ' => 'logout+jwt+extra']],
    'not a string' => [['typ' => ['logout+jwt']]],
]);

it('refuses an id_token posted as a logout_token', function (): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->idTokenClaims(['nonce' => 'n'])),
    ])->assertStatus(400);
});

it('refuses a forged signature and a missing token', function (): void {
    $foreignKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]) ?: null;
    $currentKeyId = $this->identityProvider->jwks()['keys'][0]['kid'];

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), ['typ' => 'logout+jwt'], keyId: $currentKeyId, privateKey: $foreignKey),
    ])->assertStatus(400)->assertJson(['error_description' => 'Token signature is invalid.']);

    $this->post('/auth/oidc/backchannel-logout')->assertStatus(400)->assertJson(['error_description' => 'Missing logout_token.']);
});

it('accepts each jti once', function (): void {
    $logoutToken = $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => 'only-once']), ['typ' => 'logout+jwt']);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertStatus(400)
        ->assertJson(['error_description' => 'logout_token [jti] was already used.']);
});

it('stores the jti replay key with its version and digest', function (): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => 'versioned']), ['typ' => 'logout+jwt']),
    ])->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->replay_key)->toBe('v2:jti:sha256:'.hash('sha256', 'versioned'));
});

it('refuses a jti recorded under the legacy bare SHA-256 key, even after erasure cleared the raw jti', function (): void {
    // A row written by beta.9 or earlier, restored across the upgrade, with its jti erased.
    OidcLogoutRevocation::query()->create([
        'issuer' => $this->identityProvider->issuer,
        'sub' => 'erased-subject',
        'jti' => null,
        'replay_key' => hash('sha256', 'legacy-jti'),
        'channel' => 'backchannel',
        'received_at' => Date::now(),
        'expires_at' => Date::now()->addHour(),
    ]);

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => 'legacy-jti']), ['typ' => 'logout+jwt']),
    ])->assertStatus(400)->assertJson(['error_description' => 'logout_token [jti] was already used.']);

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

it('refuses a signed logout while an erased revocation holds a replay key version it cannot compute', function (): void {
    // Left by a newer release after an unsupported rollback: the raw jti is erased.
    OidcLogoutRevocation::query()->create([
        'issuer' => $this->identityProvider->issuer,
        'jti' => null,
        'replay_key' => 'v3:jti:sha512:'.hash('sha512', 'maybe-this-token'),
        'channel' => 'backchannel',
        'received_at' => Date::now(),
        'expires_at' => Date::now()->addHour(),
    ]);

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => 'maybe-this-token']), ['typ' => 'logout+jwt']),
    ])->assertStatus(400);

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

it('accepts a signed logout once that unknown replay evidence has expired', function (): void {
    OidcLogoutRevocation::query()->create([
        'issuer' => $this->identityProvider->issuer,
        'jti' => null,
        'replay_key' => 'v3:jti:sha512:'.hash('sha512', 'old-token'),
        'channel' => 'backchannel',
        'received_at' => Date::now()->subHours(2),
        'expires_at' => Date::now()->subHour(),
    ]);

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => 'new-token']), ['typ' => 'logout+jwt']),
    ])->assertOk();
});

it('answers 400 when the IdP keys that would judge the token cannot be read', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 1);
    Http::swap(new HttpFactory);
    Http::fake(['*' => Http::response('down', 502)]);
    Log::spy();

    postLogoutToken($this, $this->identityProvider)
        ->assertStatus(400)
        ->assertJson(['error' => 'invalid_request']);
    // The rejection budget still bounds the log.
    postLogoutToken($this, $this->identityProvider)->assertStatus(429);
    Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message): bool => str_contains($message, 'HTTP 502'));
});

it('takes the logout token from the request body only', function (): void {
    $logoutToken = $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), ['typ' => 'logout+jwt']);

    $this->post('/auth/oidc/backchannel-logout?logout_token='.$logoutToken)
        ->assertStatus(400)
        ->assertJson(['error_description' => 'Missing logout_token.']);

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
});

it('answers 404 while SSO is off', function (): void {
    Config::set('oidc.enabled', false);

    postLogoutToken($this, $this->identityProvider)->assertNotFound();
});

/**
 * Regression: the package appends its session check to the `web` group, but Laravel's priority
 * list pulls `auth` ahead of anything it does not list, so without an explicit position the first
 * request after a back-channel logout reached the controller authenticated.
 */
it('does not let a revoked session reach a route behind auth', function (): void {
    postLogoutToken($this, $this->identityProvider, ['sid' => 'fake-session-1'])->assertOk();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('fake-session-1'))
        ->get('/guarded')
        ->assertRedirect('/login');
});

it('orders its session check right after the session starts and before auth', function (): void {
    $priority = app(Kernel::class)->getMiddlewarePriority();

    $session = array_search(EnsureOidcSessionIsActiveMiddleware::class, $priority, true);
    $startSession = array_search(StartSession::class, $priority, true);
    $auth = array_search(AuthenticatesRequests::class, $priority, true);

    expect($session)->not->toBeFalse()
        ->and($session)->toBe($startSession + 1)
        ->and($session)->toBeLessThan($auth);
});

it('hides the user of a revoked session from middleware an app places right after the session starts', function (Closure $placeEarlyMiddleware): void {
    $seenByEarlyMiddleware = 'not-run';
    app()->bind('early-user-middleware', function () use (&$seenByEarlyMiddleware): object {
        return new class($seenByEarlyMiddleware)
        {
            public function __construct(private mixed &$seenUserId) {}

            public function handle(mixed $request, Closure $next): mixed
            {
                $this->seenUserId = auth()->id();

                return $next($request);
            }
        };
    });
    postLogoutToken($this, $this->identityProvider, ['sid' => 'fake-session-1'])->assertOk();
    $placeEarlyMiddleware(app(Kernel::class));
    Route::middleware('web')->get('/early', fn () => auth()->check() ? 'signed-in' : 'guest');

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('fake-session-1'))
        ->get('/early')
        ->assertSeeText('guest');

    expect($seenByEarlyMiddleware)->toBeNull();
})->with([
    'in the priority list, by an app provider that boots after the package' => function (Kernel $kernel): void {
        $kernel->appendMiddlewareToGroup('web', 'early-user-middleware');
        $kernel->addToMiddlewarePriorityAfter(StartSession::class, 'early-user-middleware');
    },
    'in the web group only, before the package boots' => function (Kernel $kernel): void {
        $groups = $kernel->getMiddlewareGroups();
        $groups['web'] = array_values(array_diff($groups['web'], [EnsureOidcSessionIsActiveMiddleware::class]));
        array_splice($groups['web'], array_search(StartSession::class, $groups['web'], true) + 1, 0, 'early-user-middleware');
        $kernel->setMiddlewareGroups($groups);
        app()->register(OidcServiceProvider::class, force: true);
    },
]);

it('keeps one session check in the web group and the priority list, also after several requests', function (): void {
    $kernel = app(Kernel::class);
    $groupsBefore = $kernel->getMiddlewareGroups();
    app()->register(OidcServiceProvider::class, force: true);

    expect($kernel->getMiddlewareGroups())->toBe($groupsBefore);

    $priorityBefore = $kernel->getMiddlewarePriority();
    // An app provider that boots later puts its middleware in front of the check.
    $kernel->addToMiddlewarePriorityAfter(StartSession::class, 'early-user-middleware');
    $this->get('/probe');
    $this->get('/probe');

    array_splice($priorityBefore, array_search(EnsureOidcSessionIsActiveMiddleware::class, $priorityBefore, true) + 1, 0, 'early-user-middleware');
    expect(app('router')->middlewarePriority)->toBe($priorityBefore);
});

it('still checks the session in a web group that does not name StartSession', function (): void {
    $kernel = app(Kernel::class);
    $kernel->setMiddlewareGroups(['web' => ['app-session-start']]);
    app()->register(OidcServiceProvider::class, force: true);

    expect($kernel->getMiddlewareGroups()['web'])->toBe(['app-session-start', EnsureOidcSessionIsActiveMiddleware::class]);
});

it('keeps the session check before auth when the app priority list has no StartSession', function (): void {
    postLogoutToken($this, $this->identityProvider, ['sid' => 'fake-session-1'])->assertOk();
    $kernel = app(Kernel::class);
    $kernel->setMiddlewarePriority([AuthenticatesRequests::class]);
    app()->register(OidcServiceProvider::class, force: true);

    expect($kernel->getMiddlewarePriority())->toBe([EnsureOidcSessionIsActiveMiddleware::class, AuthenticatesRequests::class]);

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession('fake-session-1'))
        ->get('/guarded')
        ->assertRedirect('/login');
});

it('refuses a logout token whose sub, sid or jti does not fit the revocation table', function (string $claim): void {
    postLogoutToken($this, $this->identityProvider, [$claim => str_repeat('a', 256)])
        ->assertStatus(400)
        ->assertJson(['error' => 'invalid_request']);
})->with(['sub', 'sid', 'jti']);

it('accepts a sub, sid and jti of exactly 255 characters', function (): void {
    postLogoutToken($this, $this->identityProvider, ['sub' => str_repeat('s', 255), 'sid' => str_repeat('i', 255), 'jti' => str_repeat('j', 255)])
        ->assertOk();
});

it('rejects logout identifiers with invalid characters without writing a revocation', function (string $claim): void {
    postLogoutToken($this, $this->identityProvider, [$claim => "logout\x00identifier"])
        ->assertBadRequest()
        ->assertJson(['error' => 'invalid_request']);

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
})->with(['sub', 'sid', 'jti']);

it('keeps the revocation until the logout token itself expires, plus two minutes', function (): void {
    Date::setTestNow(Date::now()->startOfSecond());
    $tokenExpiresAt = Date::now()->addHours(23)->getTimestamp();

    postLogoutToken($this, $this->identityProvider, ['exp' => $tokenExpiresAt])->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->expires_at->getTimestamp())->toBe($tokenExpiresAt + 120);
});

it('keeps the revocation for the clock leeway past exp when the leeway is longer than two minutes', function (): void {
    // The validator accepts the token until exp + leeway; pruning the row
    // sooner would let a replay through (unique jti only holds while stored).
    Config::set('oidc.id_token.leeway_seconds', 300);
    Date::setTestNow(Date::now()->startOfSecond());
    $tokenExpiresAt = Date::now()->addHours(23)->getTimestamp();

    postLogoutToken($this, $this->identityProvider, ['exp' => $tokenExpiresAt])->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->expires_at->getTimestamp())->toBe($tokenExpiresAt + 300);
});

it('refuses a logout whose replay window would exceed the retention ceiling', function (): void {
    Config::set('oidc.backchannel_logout.max_retention_seconds', 172_800);
    Date::setTestNow(Date::now()->startOfSecond());
    $latestAllowedExpiry = Date::now()->addDays(2)->subSeconds(120)->getTimestamp();

    postLogoutToken($this, $this->identityProvider, ['exp' => $latestAllowedExpiry + 1])->assertStatus(400);
    postLogoutToken($this, $this->identityProvider, ['exp' => 1.0e20])->assertStatus(400);
    expect(OidcLogoutRevocation::query()->count())->toBe(0);

    postLogoutToken($this, $this->identityProvider, ['exp' => $latestAllowedExpiry])->assertOk();
    expect(OidcLogoutRevocation::query()->sole()->expires_at->getTimestamp())->toBe($latestAllowedExpiry + 120);
});

it('keeps the revocation until a fractional exp, rounded up, plus two minutes', function (float $fraction): void {
    Date::setTestNow(Date::now()->startOfSecond());
    $tokenExpiresAt = Date::now()->addHours(23)->getTimestamp();

    postLogoutToken($this, $this->identityProvider, ['exp' => $tokenExpiresAt + $fraction])->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->expires_at->getTimestamp())->toBe($tokenExpiresAt + 1 + 120);
})->with(['quarter second' => 0.25, 'half second' => 0.5]);

it('cycles the remember token of the linked user, and only a set one, without touching updated_at', function (?string $rememberToken): void {
    Date::setTestNow('2026-11-24 09:00:00');
    $user = localUser(attributes: ['remember_token' => $rememberToken]);
    linkIdentity($user, 'fake-subject-1', $this->identityProvider->issuer);
    $updatedAt = $user->fresh()->updated_at;
    Date::setTestNow('2026-11-24 10:00:00');

    postLogoutToken($this, $this->identityProvider, ['sid' => null])->assertOk();

    $user->refresh();

    if ($rememberToken === 'old-remember-token') {
        expect($user->remember_token)->not->toBe('old-remember-token')->toHaveLength(60);
    } else {
        expect($user->remember_token)->toBe($rememberToken);
    }

    expect($user->updated_at?->equalTo($updatedAt))->toBeTrue();
})->with(['set' => 'old-remember-token', 'null' => null, 'empty' => '']);

it('ends an SSO session on its next request once SSO is off, but not a local login', function (array $sessionData, string $expected): void {
    Config::set('oidc.enabled', false);

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession($sessionData)
        ->get('/probe')
        ->assertSeeText($expected);
})->with([
    'SSO session' => [fn () => ssoSession(), 'guest'],
    'local login' => [[], 'signed-in'],
]);

it('keeps an SSO session while the SSO settings cannot be read', function (): void {
    $this->mock(ProviderConfigurationRepositoryContract::class)->shouldReceive('isEnabled')->andThrow(new RuntimeException('settings store down'));

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(ssoSession())
        ->get('/probe')
        ->assertSeeText('signed-in');
});

it('refuses a token it can judge by its header without any request to the IdP', function (string $logoutToken): void {
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertStatus(400);

    Http::assertNothingSent();
})->with([
    'not a JWT' => 'not-a-jwt',
    'unreadable header' => 'e30x.e30.c2ln',
    'another type' => fn () => JWT::urlsafeB64Encode('{"alg":"RS256","typ":"at+jwt"}').'.e30.c2ln',
]);

it('asks an unreachable IdP once, not once for every logout request', function (): void {
    Http::swap(new HttpFactory);
    Http::fake(['*' => Http::response('down', 502)]);

    foreach (range(1, 5) as $ignored) {
        postLogoutToken($this, $this->identityProvider)->assertStatus(400);
    }

    Http::assertSentCount(1);
});

it('asks for unreachable keys once while discovery is cached', function (): void {
    Http::swap(new HttpFactory);
    Http::fake([
        '*/.well-known/openid-configuration' => Http::response($this->identityProvider->discoveryDocument()),
        '*' => Http::response('down', 502),
    ]);

    foreach (range(1, 5) as $ignored) {
        postLogoutToken($this, $this->identityProvider)->assertStatus(400);
    }

    Http::assertSentCount(2);
});

it('accepts a rotated logout key over the rejection limit using the shared JWKS cooldown', function (): void {
    $this->freezeSecond();
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 1);
    Config::set('oidc.cache.jwks_refetch_cooldown_seconds', 10);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'original'])->assertOk();
    $this->post('/auth/oidc/backchannel-logout')->assertBadRequest();

    $this->identityProvider->rotateSigningKey(isPreviousKeyRetired: true);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'first-rotation'])->assertOk();
    expect($this->identityProvider->jwksRequestCount)->toBe(2);

    $this->identityProvider->rotateSigningKey(isPreviousKeyRetired: true);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'second-rotation'])->assertTooManyRequests();
    $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.20']);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'second-rotation'])->assertBadRequest();
    expect($this->identityProvider->jwksRequestCount)->toBe(2);

    $this->travel(11)->seconds();
    $this->withServerVariables(['REMOTE_ADDR' => '127.0.0.1']);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'second-rotation'])->assertOk();
    expect($this->identityProvider->jwksRequestCount)->toBe(3)
        ->and(OidcLogoutRevocation::query()->count())->toBe(3);
});

it('can refresh an expired JWKS over the rejection limit while discovery is cached', function (): void {
    $this->freezeSecond();
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 1);
    Config::set('oidc.cache.jwks_ttl_seconds', 5);
    Config::set('oidc.cache.jwks_refetch_cooldown_seconds', 10);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'original'])->assertOk();
    $this->post('/auth/oidc/backchannel-logout')->assertBadRequest();

    $this->travel(6)->seconds();
    $this->identityProvider->rotateSigningKey(isPreviousKeyRetired: true);
    postLogoutToken($this, $this->identityProvider, ['jti' => 'rotation'])->assertOk();
    expect($this->identityProvider->jwksRequestCount)->toBe(2);

    $this->travel(6)->seconds();
    postLogoutToken($this, $this->identityProvider, ['jti' => 'within-cooldown'])->assertTooManyRequests();
    expect($this->identityProvider->jwksRequestCount)->toBe(2);
});

it('does not refetch keys for an over-limit sender when the JWKS cooldown is disabled', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 1);
    Config::set('oidc.cache.jwks_refetch_cooldown_seconds', 0);
    postLogoutToken($this, $this->identityProvider)->assertOk();
    $this->post('/auth/oidc/backchannel-logout')->assertStatus(400);
    $header = JWT::urlsafeB64Encode('{"alg":"RS256","typ":"logout+jwt","kid":"unknown"}');

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => "{$header}.e30.c2ln"])->assertTooManyRequests();
    Http::assertSentCount(2);

    $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.20']);
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => "{$header}.e30.c2ln"])->assertStatus(400);
    Http::assertSentCount(3);
});

it('lets the first request read the keys when the rejection limit is 0', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 0);

    postLogoutToken($this, $this->identityProvider)->assertOk();
    $this->post('/auth/oidc/backchannel-logout')->assertTooManyRequests();
});

it('does not tell the caller which host it could not reach', function (): void {
    Config::set('oidc.http.server_origin', 'https://idp.internal.example');
    Http::swap(new HttpFactory);
    Http::fake([
        '*/.well-known/openid-configuration' => Http::response($this->identityProvider->discoveryDocument()),
        '*' => Http::response('down', 503),
    ]);
    Log::spy();

    postLogoutToken($this, $this->identityProvider)
        ->assertStatus(400)
        ->assertExactJson(['error' => 'invalid_request', 'error_description' => 'The logout_token could not be checked.']);
    Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message): bool => str_contains($message, 'idp.internal.example'));
});

it('still answers when the rejection counter fails', function (): void {
    RateLimiter::shouldReceive('tooManyAttempts')->andThrow(new RuntimeException('database is locked'));
    RateLimiter::shouldReceive('increment')->andThrow(new RuntimeException('database is locked'));
    Log::spy();

    postLogoutToken($this, $this->identityProvider, ['jti' => 'same'])->assertOk();
    postLogoutToken($this, $this->identityProvider, ['jti' => 'same'])
        ->assertStatus(400)
        ->assertJson(['error_description' => 'logout_token [jti] was already used.']);
    Log::shouldHaveReceived('warning')->withArgs(fn (string $message, array $context = []): bool => str_contains($message, 'could not be counted') && $context === ['exception' => RuntimeException::class])->once();
});

it('still reads the keys for a sender below the rejection limit', function (): void {
    Config::set('oidc.backchannel_logout.rejected_requests_per_minute', 2);
    $this->post('/auth/oidc/backchannel-logout')->assertStatus(400);

    postLogoutToken($this, $this->identityProvider)->assertOk();
});

it('may request the IdP by default when the service is called directly', function (): void {
    $logoutToken = $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['sid' => 'direct']), ['typ' => 'logout+jwt']);

    expect(app(BackChannelLogoutService::class)->handle($logoutToken)->sessionId)->toBe('direct');
});

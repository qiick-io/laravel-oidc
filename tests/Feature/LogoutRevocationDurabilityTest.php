<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Scope;
use Illuminate\Database\QueryException;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Testing\FakeIdentityProvider;

/*
 * The security core of the durable oidc_logout_revocations table.
 * - unique (issuer, jti) refuses replay
 * - cache miss never means "not revoked" (table answers)
 * - failed table read means revoked (fail closed)
 */

beforeEach(function (): void {
    $this->identityProvider = FakeIdentityProvider::fake();
    Route::middleware('web')->get('/probe', fn () => auth()->check() ? 'signed-in' : 'guest');
});

/**
 * @return array<string, mixed>
 */
function durableSsoSession(?string $sessionId = 'fake-session-1', string $subject = 'fake-subject-1', ?int $authenticatedAt = null): array
{
    return storedSsoSession(new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: $subject,
        sessionId: $sessionId,
        idToken: 'header.payload.signature',
        authenticatedAt: $authenticatedAt ?? Date::now()->getTimestamp(),
    ));
}

it('persists a back-channel logout in oidc_logout_revocations', function (): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign(
            $this->identityProvider->logoutTokenClaims(['sid' => 'fake-session-1', 'jti' => 'jti-one']),
            ['typ' => 'logout+jwt'],
        ),
    ])->assertOk();

    $row = OidcLogoutRevocation::query()->sole();

    expect($row->issuer)->toBe('https://idp.example.com/realms/test')
        ->and($row->sid)->toBe('fake-session-1')
        ->and($row->jti)->toBe('jti-one')
        ->and($row->channel)->toBe('backchannel');
});

it('persists the logout channel the caller sets, not only the DB default', function (): void {
    app(SessionRevocationService::class)->revoke(new LogoutTokenData(
        issuer: 'https://idp.example.com/realms/test',
        subject: null,
        sessionId: 'channel-sid',
        tokenId: 'jti-channel',
        expiresAt: Date::now()->addHour()->getTimestamp(),
        channel: 'frontchannel',
    ));

    expect(OidcLogoutRevocation::query()->sole()->channel)->toBe('frontchannel');
});

it('refuses a replayed logout_token via the unique (issuer, jti) key', function (): void {
    $logoutToken = $this->identityProvider->sign(
        $this->identityProvider->logoutTokenClaims(['sid' => 'fake-session-1', 'jti' => 'jti-replay']),
        ['typ' => 'logout+jwt'],
    );

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();

    // Drop the cache jti pre-check so only the table unique key can refuse the replay.
    Cache::flush();

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertStatus(400);

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

it('accepts an IdP retry when the durable insert failed on the first attempt', function (): void {
    $logoutToken = $this->identityProvider->sign(
        $this->identityProvider->logoutTokenClaims(['sid' => 'fake-session-1', 'jti' => 'jti-insert-fail']),
        ['typ' => 'logout+jwt'],
    );

    $shouldFailInsert = true;
    OidcLogoutRevocation::creating(function () use (&$shouldFailInsert): void {
        if (! $shouldFailInsert) {
            return;
        }

        $shouldFailInsert = false;

        throw new RuntimeException('forced insert failure');
    });

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertStatus(500);

    expect(OidcLogoutRevocation::query()->count())->toBe(0);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->jti)->toBe('jti-insert-fail');

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(durableSsoSession('fake-session-1'))
        ->get('/probe')
        ->assertSeeText('guest');
});

it('does not treat a cache-only jti hit as a terminal replay', function (): void {
    $issuer = 'https://idp.example.com/realms/test';
    $tokenId = 'jti-cache-ghost';
    Cache::put('oidc:logout-jti:'.hash('sha256', $issuer.'|'.$tokenId), true, 600);

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign(
            $this->identityProvider->logoutTokenClaims(['sid' => 'fake-session-1', 'jti' => $tokenId]),
            ['typ' => 'logout+jwt'],
        ),
    ])->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->jti)->toBe($tokenId);
});

it('still revokes after a cache flush because only the table answers not-revoked', function (): void {
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign(
            $this->identityProvider->logoutTokenClaims(['sid' => 'fake-session-1', 'jti' => 'jti-cache']),
            ['typ' => 'logout+jwt'],
        ),
    ])->assertOk();

    Cache::flush();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(durableSsoSession('fake-session-1'))
        ->get('/probe')
        ->assertSeeText('guest');
});

it('keeps revocations effective with a cold cache in the app time zone', function (string $timezone, ?string $logoutSessionId, int $sessionAgeMinutes, int $minutesAfterLogout): void {
    $previousTimezone = date_default_timezone_get();
    Config::set('app.timezone', $timezone);
    date_default_timezone_set($timezone);

    try {
        Config::set('session.lifetime', 120);
        Date::setTestNow(Date::parse('2026-12-06T14:00:00Z'));
        $authenticatedAt = Date::now()->subMinutes($sessionAgeMinutes)->getTimestamp();
        $this->post('/auth/oidc/backchannel-logout', [
            'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims([
                'sid' => $logoutSessionId,
                'sub' => $logoutSessionId === null ? 'fake-subject-1' : null,
            ]), ['typ' => 'logout+jwt']),
        ])->assertOk();

        $row = OidcLogoutRevocation::query()->sole();
        expect($row->getRawOriginal('received_at'))->toBe('2026-12-06 14:00:00')
            ->and($row->getRawOriginal('expires_at'))->toBe('2026-12-06 16:00:00')
            ->and($row->getRawOriginal('created_at'))->toBe('2026-12-06 14:00:00')
            ->and($row->getRawOriginal('updated_at'))->toBe('2026-12-06 14:00:00')
            ->and($row->received_at->toIso8601String())->toBe('2026-12-06T14:00:00+00:00')
            ->and($row->expires_at->toIso8601String())->toBe('2026-12-06T16:00:00+00:00');

        Cache::flush();
        $this->travel($minutesAfterLogout)->minutes();
        $session = durableSsoSession($logoutSessionId ?? 'subject-session', authenticatedAt: $authenticatedAt);

        // Check a second request too, after the first warmed the cache from the ledger.
        for ($requestNumber = 0; $requestNumber < 2; $requestNumber++) {
            $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
                ->withSession($session)
                ->get('/probe')->assertOk()->assertSeeText('guest');
        }
    } finally {
        date_default_timezone_set($previousTimezone);
    }
})->with([
    'subject only in UTC' => ['UTC', null, 60, 1],
    'subject only west of UTC' => ['America/New_York', null, 60, 1],
    'session only in UTC' => ['UTC', 'fake-session-1', 1, 90],
    'session only east of UTC' => ['Europe/Rome', 'fake-session-1', 1, 90],
]);

it('refuses a revoked session on a protected route outside web when the middleware is installed', function (): void {
    Route::middleware([StartSession::class, 'auth', EnsureOidcSessionIsActiveMiddleware::class])
        ->get('/api/me', fn () => 'protected response');

    $user = new GenericUser(['id' => 1, 'remember_token' => null]);
    $session = durableSsoSession(authenticatedAt: Date::now()->subMinute()->getTimestamp());

    $this->actingAs($user)->withSession($session)
        ->getJson('/api/me')->assertOk()->assertSeeText('protected response');

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(), ['typ' => 'logout+jwt']),
    ])->assertOk();

    $this->actingAs($user)->withSession($session)
        ->getJson('/api/me')->assertUnauthorized()->assertDontSeeText('protected response');
});

it('treats a failed table read as revoked and logs only the exception type', function (): void {
    Log::spy();
    $identity = new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'fake-subject-1',
        sessionId: 'fake-session-1',
        idToken: 'header.payload.signature',
        authenticatedAt: Date::now()->getTimestamp(),
    );

    // Force the Eloquent query to throw without DDL (MySQL commits on RENAME
    // and would destroy RefreshDatabase savepoints; PostgreSQL aborts).
    OidcLogoutRevocation::addGlobalScope('oidc-fail-closed-test', new class($identity) implements Scope
    {
        public function __construct(private readonly IdentitySessionData $identity) {}

        public function apply(Builder $builder, Model $model): void
        {
            throw new QueryException(
                'testing',
                'select * from oidc_logout_revocations where sub = ? or sid = ?',
                [$this->identity->subject, $this->identity->sessionId],
                new RuntimeException('Forced read failure.'),
            );
        }
    });

    try {
        expect(app(SessionRevocationService::class)->isRevoked($identity))->toBeTrue();
        Log::shouldHaveReceived('warning')->withArgs(
            fn (string $message, array $context): bool => str_contains($message, 'logout revocation table read failed')
                && $context === ['exception' => QueryException::class],
        );
    } finally {
        Model::clearBootedModels();
    }
});

it('serves local and OIDC logins when the app allows week-long sessions', function (): void {
    Config::set('session.lifetime', 10_080);
    $user = new GenericUser(['id' => 1, 'remember_token' => null]);

    $this->get('/probe')->assertOk()->assertSeeText('guest');
    $this->actingAs($user)->get('/probe')->assertOk()->assertSeeText('signed-in');
    $this->withSession(durableSsoSession(authenticatedAt: Date::now()->subDays(2)->getTimestamp()))
        ->get('/probe')
        ->assertOk()
        ->assertSeeText('signed-in');
});

it('does not treat a cold cache as proof of not-revoked when a sub-only row exists', function (): void {
    app(SessionRevocationService::class)->revoke(new LogoutTokenData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'fake-subject-1',
        sessionId: null,
        tokenId: 'jti-sub',
        expiresAt: Date::now()->addHour()->getTimestamp(),
        channel: 'backchannel',
    ));

    Cache::flush();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(durableSsoSession(sessionId: 'any-sid', subject: 'fake-subject-1', authenticatedAt: Date::now()->subMinute()->getTimestamp()))
        ->get('/probe')
        ->assertSeeText('guest');
});

it('answers not-revoked only when the table has no matching live row', function (): void {
    $identity = new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'untouched-subject',
        sessionId: 'untouched-sid',
        idToken: 'header.payload.signature',
        authenticatedAt: Date::now()->getTimestamp(),
    );

    expect(app(SessionRevocationService::class)->isRevoked($identity))->toBeFalse();
});

it('keeps a session revoked from the cache alone after the table row is gone', function (string $mode): void {
    $service = app(SessionRevocationService::class);
    $cutOff = Date::now()->getTimestamp();

    if ($mode === 'sid') {
        $service->revoke(new LogoutTokenData(
            issuer: 'https://idp.example.com/realms/test',
            subject: null,
            sessionId: 'cache-only-sid',
            tokenId: 'jti-cache-only-sid',
            expiresAt: Date::now()->addHour()->getTimestamp(),
        ));
    } else {
        $service->revoke(new LogoutTokenData(
            issuer: 'https://idp.example.com/realms/test',
            subject: 'cache-only-subject',
            sessionId: null,
            tokenId: 'jti-cache-only-sub',
            expiresAt: Date::now()->addHour()->getTimestamp(),
        ));
    }

    OidcLogoutRevocation::query()->delete();

    expect($service->isRevoked(new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: $mode === 'sid' ? 'anyone' : 'cache-only-subject',
        sessionId: $mode === 'sid' ? 'cache-only-sid' : 'any-sid',
        idToken: 'header.payload.signature',
        authenticatedAt: $cutOff,
    )))->toBeTrue();
})->with(['sid', 'sub']);

it('revokes a subject session authenticated at the cut-off instant, not one after', function (bool $useCache): void {
    Date::setTestNow('2026-11-22 12:00:00');
    $cutOff = Date::now()->getTimestamp();

    $service = app(SessionRevocationService::class);
    $service->revoke(new LogoutTokenData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'cut-off-subject',
        sessionId: null,
        tokenId: 'jti-cut-off-'.($useCache ? 'cache' : 'table'),
        expiresAt: Date::now()->addHour()->getTimestamp(),
    ));

    if (! $useCache) {
        Cache::flush();
    } else {
        OidcLogoutRevocation::query()->delete();
    }

    expect($service->isRevoked(new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'cut-off-subject',
        sessionId: 'sid-a',
        idToken: 'header.payload.signature',
        authenticatedAt: $cutOff,
    )))->toBeTrue()
        ->and($service->isRevoked(new IdentitySessionData(
            issuer: 'https://idp.example.com/realms/test',
            subject: 'cut-off-subject',
            sessionId: 'sid-b',
            idToken: 'header.payload.signature',
            authenticatedAt: $cutOff + 1,
        )))->toBeFalse();
})->with([
    'via table' => false,
    'via cache' => true,
]);

it('sets expires_at to the later of revocation lifetime and token exp plus 120 seconds', function (int $revocationTtl, ?int $tokenSecondsFromNow, int $expectedOffsetFromNow): void {
    Date::setTestNow('2026-11-22 12:00:00');
    $receivedAt = Date::now()->getTimestamp();
    $tokenId = 'jti-ttl-'.$revocationTtl.'-'.($tokenSecondsFromNow ?? 'null');

    $service = new SessionRevocationService(Cache::store(), $revocationTtl, app(Dispatcher::class), leewaySeconds: 60);
    $service->revoke(new LogoutTokenData(
        issuer: 'https://idp.example.com/realms/test',
        subject: null,
        sessionId: 'ttl-sid-'.$tokenId,
        tokenId: $tokenId,
        expiresAt: $tokenSecondsFromNow === null ? null : $receivedAt + $tokenSecondsFromNow,
    ));

    expect(OidcLogoutRevocation::query()->where('jti', $tokenId)->sole()->expires_at->getTimestamp())
        ->toBe($receivedAt + $expectedOffsetFromNow);
})->with([
    'token window wins' => [60, 30, 150],
    'revocation lifetime wins' => [300, 30, 300],
    'null token exp uses revocation lifetime' => [180, null, 180],
]);

it('prunes expired logout revocation rows', function (): void {
    OidcLogoutRevocation::query()->create([
        'issuer' => 'https://idp.example.com/realms/test',
        'sid' => 'old',
        'sub' => null,
        'jti' => 'jti-old',
        'channel' => 'backchannel',
        'received_at' => Date::now()->subDay(),
        'expires_at' => Date::now()->subHour(),
    ]);
    OidcLogoutRevocation::query()->create([
        'issuer' => 'https://idp.example.com/realms/test',
        'sid' => 'live',
        'sub' => null,
        'jti' => 'jti-live',
        'channel' => 'backchannel',
        'received_at' => Date::now(),
        'expires_at' => Date::now()->addDay(),
    ]);

    $this->artisan('oidc:prune-logout-revocations')
        ->expectsOutputToContain('Deleted 1 expired logout revocation')
        ->assertSuccessful();

    expect(OidcLogoutRevocation::query()->sole()->jti)->toBe('jti-live');
});

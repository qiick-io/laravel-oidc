<?php

declare(strict_types=1);

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Events\OidcLogoutReceivedEvent;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Testing\FakeIdentityProvider;

/*
 * The cache in front of oidc_logout_revocations (standards review M10): it
 * may only answer "revoked", it is warmed on write and on a table hit, and
 * it never outlives the row it mirrors. Deleting the rows after a revocation
 * shows what the cache alone answers.
 */

const CACHE_TEST_ISSUER = 'https://idp.example.com/realms/test';

beforeEach(function (): void {
    FakeIdentityProvider::fake();
    Date::setTestNow('2026-11-23 12:00:00');
});

function cachedSession(?string $sessionId, string $subject = 'fake-subject-1', ?int $authenticatedAt = null): IdentitySessionData
{
    return new IdentitySessionData(
        issuer: CACHE_TEST_ISSUER,
        subject: $subject,
        sessionId: $sessionId,
        idToken: 'header.payload.signature',
        authenticatedAt: $authenticatedAt ?? Date::now()->subMinute()->getTimestamp(),
    );
}

function revokeForCacheTest(?string $sessionId, ?string $subject, string $tokenId): void
{
    app(SessionRevocationService::class)->revoke(new LogoutTokenData(
        issuer: CACHE_TEST_ISSUER,
        subject: $subject,
        sessionId: $sessionId,
        tokenId: $tokenId,
        expiresAt: Date::now()->addMinutes(2)->getTimestamp(),
    ));
}

function isCachedSessionRevoked(IdentitySessionData $identity): bool
{
    return app(SessionRevocationService::class)->isRevoked($identity);
}

it('answers from the cache it warmed on write until the row expires', function (?string $sessionId, ?string $subject): void {
    $session = cachedSession($sessionId);
    revokeForCacheTest($sessionId, $subject, 'jti-write');
    $expiresAt = OidcLogoutRevocation::query()->sole()->expires_at;
    OidcLogoutRevocation::query()->delete();

    expect(isCachedSessionRevoked($session))->toBeTrue();

    Date::setTestNow($expiresAt->subSecond());
    expect(isCachedSessionRevoked($session))->toBeTrue();

    Date::setTestNow($expiresAt);
    expect(isCachedSessionRevoked($session))->toBeFalse();
})->with([
    'sid' => ['fake-session-1', null],
    'sub only' => [null, 'fake-subject-1'],
]);

it('re-warms the cache from a table hit, until the row expires', function (?string $sessionId, ?string $subject): void {
    $session = cachedSession($sessionId);
    revokeForCacheTest($sessionId, $subject, 'jti-read');
    $expiresAt = OidcLogoutRevocation::query()->sole()->expires_at;
    Cache::flush();

    expect(isCachedSessionRevoked($session))->toBeTrue();

    OidcLogoutRevocation::query()->delete();

    expect(isCachedSessionRevoked($session))->toBeTrue();

    Date::setTestNow($expiresAt);
    expect(isCachedSessionRevoked($session))->toBeFalse();
})->with([
    'sid' => ['fake-session-1', null],
    'sub only' => [null, 'fake-subject-1'],
]);

it('uses the revocation table during a cache outage', function (string $keyType): void {
    Event::fake([OidcLogoutReceivedEvent::class]);
    Log::spy();
    $cache = Mockery::mock(Repository::class);
    $cache->shouldReceive('put')->andThrow(new RuntimeException('Cache unavailable'));
    $cache->shouldReceive('has')->andThrow(new RuntimeException('Cache unavailable'));
    $cache->shouldReceive('get')->andThrow(new RuntimeException('Cache unavailable'));
    $service = new SessionRevocationService($cache, 3_600, app(Dispatcher::class), 60);
    $sessionId = $keyType === 'sid' ? 'sid-1' : null;

    expect($service->isRevoked(cachedSession($sessionId)))->toBeFalse();
    $service->revoke(new LogoutTokenData(CACHE_TEST_ISSUER, 'fake-subject-1', $sessionId, 'jti-cache-outage', null));
    expect($service->isRevoked(cachedSession($sessionId)))->toBeTrue();
    Event::assertDispatched(OidcLogoutReceivedEvent::class);
    Log::shouldHaveReceived('warning')->with('OIDC logout revocation cache read failed; checking the table.', [
        'exception' => RuntimeException::class,
    ])->atLeast()->once();
    Log::shouldHaveReceived('warning')->with('OIDC logout revocation cache write failed; the table still covers the session.', [
        'exception' => RuntimeException::class,
    ])->atLeast()->once();
})->with(['sid', 'sub']);

it('uses the subject for sessions without a sid without broadening a sid-scoped logout', function (): void {
    revokeForCacheTest('sid-1', 'fake-subject-1', 'jti-with-sid');

    expect(isCachedSessionRevoked(cachedSession(null)))->toBeTrue()
        ->and(isCachedSessionRevoked(cachedSession('sid-1')))->toBeTrue()
        ->and(isCachedSessionRevoked(cachedSession('sid-2')))->toBeFalse()
        ->and(isCachedSessionRevoked(cachedSession(null, 'fake-subject-1', Date::now()->addSecond()->getTimestamp())))->toBeFalse();
});

it('keeps the sub cut-off in the cache: later sessions of the user stay signed in', function (): void {
    revokeForCacheTest(null, 'fake-subject-1', 'jti-cut-off');
    OidcLogoutRevocation::query()->delete();

    expect(isCachedSessionRevoked(cachedSession(null, authenticatedAt: Date::now()->getTimestamp())))->toBeTrue()
        ->and(isCachedSessionRevoked(cachedSession(null, authenticatedAt: Date::now()->addSecond()->getTimestamp())))->toBeFalse();
});

it('ends an OIDC session when the configured ledger cannot cover its lifetime', function (): void {
    Config::set('oidc.enabled', false);
    Config::set('oidc.backchannel_logout.max_retention_seconds', 10_800);
    Config::set('session.lifetime', 181);

    expect(isCachedSessionRevoked(cachedSession('session-outside-retention')))->toBeTrue();
});

it('limits SID cache writes to one day and still revokes from the database for the app session lifetime', function (): void {
    Config::set('session.lifetime', 10_080);
    $receivedAt = Date::now()->toImmutable();
    $session = cachedSession('long-lived-sid');
    $cacheKey = SessionRevocationService::cacheKey('sid', CACHE_TEST_ISSUER, 'long-lived-sid');
    revokeForCacheTest('long-lived-sid', null, 'week-long-revocation');

    expect(OidcLogoutRevocation::query()->sole()->expires_at->getTimestamp())->toBe($receivedAt->addWeek()->getTimestamp());

    Date::setTestNow($receivedAt->addDay()->subSecond());
    expect(Cache::has($cacheKey))->toBeTrue();

    Date::setTestNow($receivedAt->addDay());
    expect(Cache::has($cacheKey))->toBeFalse()
        ->and(isCachedSessionRevoked($session))->toBeTrue()
        ->and(Cache::has($cacheKey))->toBeTrue();

    Date::setTestNow($receivedAt->addDays(2));
    expect(Cache::has($cacheKey))->toBeFalse();

    Date::setTestNow($receivedAt->addWeek());
    expect(isCachedSessionRevoked($session))->toBeFalse();
});

it('keeps a sid and a sub with the same value apart in the cache', function (): void {
    revokeForCacheTest(null, 'shared-value', 'jti-sub-shared');
    OidcLogoutRevocation::query()->delete();

    expect(isCachedSessionRevoked(cachedSession('shared-value', subject: 'another-subject')))->toBeFalse();
});

it('keeps the cache entries of two sessions of one issuer apart', function (): void {
    revokeForCacheTest('session-a', null, 'jti-a');
    OidcLogoutRevocation::query()->delete();

    expect(isCachedSessionRevoked(cachedSession('session-a')))->toBeTrue()
        ->and(isCachedSessionRevoked(cachedSession('session-b')))->toBeFalse();
});

it('keeps the cache entries of one session id at two issuers apart', function (): void {
    revokeForCacheTest('fake-session-1', null, 'jti-issuer');
    OidcLogoutRevocation::query()->delete();

    $otherIssuerSession = new IdentitySessionData(
        issuer: 'https://other-idp.example.com',
        subject: 'fake-subject-1',
        sessionId: 'fake-session-1',
        idToken: 'header.payload.signature',
        authenticatedAt: Date::now()->subMinute()->getTimestamp(),
    );

    expect(isCachedSessionRevoked($otherIssuerSession))->toBeFalse();
});

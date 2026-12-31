<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Qiick\HttpBasics\Laravel\HttpBasicsServiceProvider;
use Qiick\HttpBasics\Security\SetSecurityHeadersMiddleware;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Events\OidcLogoutReceivedEvent;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;
use Qiick\Oidc\Http\Controllers\FrontChannelLogoutController;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Testing\FakeIdentityProvider;

/*
 * Front-channel logout behind oidc.frontchannel_logout.enabled (default off).
 * oidc.routes.except skips selected named routes.
 */

beforeEach(function (): void {
    $this->identityProvider = FakeIdentityProvider::fake();
    Route::middleware('web')->get('/probe', fn () => auth()->check() ? 'signed-in' : 'guest');
});

it('keeps its frame-ancestors under the laravel-http-basics strict CSP profile', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    Config::set('http-basics.security.csp.profile', 'strict');
    app()->register(HttpBasicsServiceProvider::class);
    app(HttpKernel::class)->prependMiddleware(SetSecurityHeadersMiddleware::class);

    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode($this->identityProvider->issuer).'&sid=front-sid-1')
        ->assertOk()
        ->assertHeader('Content-Security-Policy', 'frame-ancestors https://idp.example.com');

    // Every other response gets the strict policy, which forbids framing.
    expect((string) $this->get('/probe')->headers->get('Content-Security-Policy'))
        ->toContain("frame-ancestors 'none'")
        ->toContain("'strict-dynamic'");
});

it('answers 404 for front-channel logout while the flag is off', function (): void {
    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode($this->identityProvider->issuer).'&sid=s1')
        ->assertNotFound();
});

it('keeps the browser logout limits separate from each other and other app throttles', function (): void {
    Route::middleware('throttle:1,1')->get('/app-rate-limited', fn () => 'ok');
    $this->freezeTime();

    for ($requestNumber = 1; $requestNumber <= 60; $requestNumber++) {
        $this->get('/auth/oidc/frontchannel-logout')->assertNotFound();
    }

    $this->get('/auth/oidc/frontchannel-logout')->assertTooManyRequests();
    $this->get('/auth/oidc/logged-out')->assertRedirect('/');
    $this->get('/app-rate-limited')->assertOk();
});

it('revokes the IdP session from iss and sid when front-channel logout is on', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    $issuer = $this->identityProvider->issuer;

    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode($issuer).'&sid=front-sid-1')
        ->assertOk()
        ->assertContent('')
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertHeader('Content-Security-Policy', 'frame-ancestors https://idp.example.com');

    $row = OidcLogoutRevocation::query()->sole();

    expect($row->channel)->toBe('frontchannel')
        ->and($row->sid)->toBe('front-sid-1')
        ->and($row->jti)->toBeNull();

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession(storedSsoSession(new IdentitySessionData(
            issuer: $issuer,
            subject: 'user-1',
            sessionId: 'front-sid-1',
            idToken: 'header.payload.signature',
            authenticatedAt: Date::now()->getTimestamp(),
        )))
        ->get('/probe')
        ->assertSeeText('guest');
});

it('acknowledges a repeated front-channel logout without extending it or dispatching another event', function (): void {
    Event::fake([OidcLogoutReceivedEvent::class]);
    Config::set('oidc.frontchannel_logout.enabled', true);
    $logoutUrl = '/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => 'front-sid-1']);

    $this->get($logoutUrl)->assertOk();
    $originalExpiry = OidcLogoutRevocation::query()->sole()->expires_at;

    $this->travel(1)->seconds();
    $this->get($logoutUrl)->assertOk()->assertHeader('Cache-Control', 'no-store, private');

    $revocation = OidcLogoutRevocation::query()->sole();
    expect($revocation->replay_key)->not->toBeNull()
        ->and($revocation->expires_at->equalTo($originalExpiry))->toBeTrue();
    Event::assertDispatchedTimes(OidcLogoutReceivedEvent::class, 1);
});

it('records a fresh front-channel revocation when the matching row expired before pruning', function (): void {
    Event::fake([OidcLogoutReceivedEvent::class]);
    Config::set('oidc.frontchannel_logout.enabled', true);
    $issuer = $this->identityProvider->issuer;
    $otherIssuer = 'https://another-provider.example.test';
    $logoutUrl = '/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $issuer, 'sid' => 'front-sid-1']);

    $this->get($logoutUrl)->assertOk();
    $originalRevocation = OidcLogoutRevocation::query()->sole();
    $originalExpiry = $originalRevocation->expires_at;
    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $issuer, 'sid' => 'front-sid-2']))->assertOk();
    Config::set('oidc.issuer', $otherIssuer);
    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $otherIssuer, 'sid' => 'front-sid-1']))->assertOk();
    Config::set('oidc.issuer', $issuer);

    $this->travelTo($originalExpiry->copy()->addSecond());
    $this->get($logoutUrl)->assertOk();

    $revocation = OidcLogoutRevocation::query()->where('issuer', $issuer)->where('sid', 'front-sid-1')->sole();
    expect($revocation->received_at->isAfter($originalExpiry))->toBeTrue()
        ->and($revocation->expires_at->isAfter($revocation->received_at))->toBeTrue()
        ->and($revocation->getKey())->not->toBe($originalRevocation->getKey())
        ->and(OidcLogoutRevocation::query()->count())->toBe(3);
    Event::assertDispatchedTimes(OidcLogoutReceivedEvent::class, 4);
});

it('keeps front-channel SID keys separate from signed back-channel JTI keys', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    $sessionId = 'front-sid-1';

    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => $sessionId]))->assertOk();
    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['jti' => $sessionId]), ['typ' => 'logout+jwt']),
    ])->assertOk();

    $frontChannelRevocation = OidcLogoutRevocation::query()->where('channel', 'frontchannel')->sole();

    expect($frontChannelRevocation->replay_key)->toBe('v2:sid:sha256:'.hash('sha256', $sessionId))
        ->and(OidcLogoutRevocation::query()->distinct()->count('replay_key'))->toBe(2);
});

it('acknowledges a SID still revoked under the legacy front: key without a second row', function (): void {
    Event::fake([OidcLogoutReceivedEvent::class]);
    Config::set('oidc.frontchannel_logout.enabled', true);
    OidcLogoutRevocation::query()->create([
        'issuer' => $this->identityProvider->issuer,
        'sid' => 'legacy-sid',
        'replay_key' => 'front:'.hash('sha224', 'legacy-sid'),
        'channel' => 'frontchannel',
        'received_at' => Date::now(),
        'expires_at' => Date::now()->addHour(),
    ]);

    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => 'legacy-sid']))->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->replay_key)->toBe('front:'.hash('sha224', 'legacy-sid'));
    Event::assertNotDispatched(OidcLogoutReceivedEvent::class);
});

it('replaces an expired legacy front: row with a current-format revocation', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    OidcLogoutRevocation::query()->create([
        'issuer' => $this->identityProvider->issuer,
        'sid' => 'legacy-sid',
        'replay_key' => 'front:'.hash('sha224', 'legacy-sid'),
        'channel' => 'frontchannel',
        'received_at' => Date::now()->subHours(2),
        'expires_at' => Date::now()->subHour(),
    ]);

    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => 'legacy-sid']))->assertOk();

    expect(OidcLogoutRevocation::query()->sole()->replay_key)->toBe('v2:sid:sha256:'.hash('sha256', 'legacy-sid'));
});

it('refuses front-channel logout without both iss and sid', function (string $query): void {
    Config::set('oidc.frontchannel_logout.enabled', true);

    $this->get('/auth/oidc/frontchannel-logout'.$query)->assertStatus(400);
})->with([
    'missing both' => [''],
    'iss only' => ['?iss=https://idp.example.com/realms/test'],
    'sid only' => ['?sid=s1'],
]);

it('refuses a front-channel iss that is not the configured issuer', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);

    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode('https://evil.example.com').'&sid=s1')
        ->assertStatus(400);
});

it('refuses a sid that does not fit the revocation table', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => str_repeat('a', 256)]))
        ->assertStatus(400);

    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $this->identityProvider->issuer, 'sid' => str_repeat('a', 255)]))
        ->assertOk();
});

it('refuses empty, list-shaped or padded iss and sid, without caching the error', function (string $query): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    $issuer = urlencode($this->identityProvider->issuer);

    $this->get('/auth/oidc/frontchannel-logout?'.str_replace('{issuer}', $issuer, $query))
        ->assertStatus(400)
        ->assertHeader('Cache-Control', 'no-store, private');

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
})->with([
    'empty iss' => ['iss=&sid=s1'],
    'empty sid' => ['iss={issuer}&sid='],
    'iss as a list' => ['iss[]={issuer}&sid=s1'],
    'sid as a list' => ['iss={issuer}&sid[]=s1'],
]);

it('refuses empty or padded values even in an app without the TrimStrings middleware', function (?string $issuer, string $sessionId, string $error): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    // Called directly: Laravel's global TrimStrings and ConvertEmptyStringsToNull would otherwise clean the query first.
    $request = Request::create('/auth/oidc/frontchannel-logout', 'GET', ['iss' => $issuer ?? $this->identityProvider->issuer, 'sid' => $sessionId]);

    $response = app()->call(FrontChannelLogoutController::class, ['request' => $request]);

    expect($response->getStatusCode())->toBe(400)
        ->and($response->getContent())->toBe($error);
})->with([
    'padded sid' => [null, ' s1', 'Front-channel logout [sid] has leading or trailing whitespace.'],
    'empty sid' => [null, '', 'Front-channel logout requires both [iss] and [sid].'],
    'empty iss' => ['', 's1', 'Front-channel logout requires both [iss] and [sid].'],
    'invalid issuer characters' => ["https://idp.example.com/a\tb", 's1', 'Front-channel logout [iss] or [sid] contains invalid characters.'],
    'invalid session characters' => [null, "session\x7Fidentifier", 'Front-channel logout [iss] or [sid] contains invalid characters.'],
]);

it('lets only the issuer origin frame the endpoint', function (string $issuer, string $frameAncestors): void {
    Config::set(['oidc.frontchannel_logout.enabled' => true, 'oidc.issuer' => $issuer]);

    $this->get('/auth/oidc/frontchannel-logout?'.http_build_query(['iss' => $issuer, 'sid' => 's1']))
        ->assertOk()
        ->assertHeader('Content-Security-Policy', 'frame-ancestors '.$frameAncestors);
})->with([
    'with a port' => ['https://idp.example.com:8443/realms/test', 'https://idp.example.com:8443'],
    'not a URL' => ['urn:example:idp', "'none'"],
]);

it('answers 400, not 500, when the app repository is enabled but cannot build its configuration', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    app()->bind(ProviderConfigurationRepositoryContract::class, fn (): ProviderConfigurationRepositoryContract => new class implements ProviderConfigurationRepositoryContract
    {
        public function isEnabled(): bool
        {
            return true;
        }

        public function configuration(): ProviderConfigurationData
        {
            throw new OidcNotConfiguredException('The settings row is incomplete.');
        }
    });

    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode($this->identityProvider->issuer).'&sid=front-sid-1')
        ->assertStatus(400)
        ->assertContent('Front-channel logout is not configured.');

    expect(OidcLogoutRevocation::query()->count())->toBe(0);
});

it('keeps the issuer and session ID out of the log when the revocation cannot be stored', function (): void {
    Config::set('oidc.frontchannel_logout.enabled', true);
    OidcLogoutRevocation::creating(fn (OidcLogoutRevocation $revocation) => $revocation->setAttribute('no_such_column', 'x'));
    $logged = [];
    Event::listen(MessageLogged::class, function (MessageLogged $event) use (&$logged): void {
        $logged[] = $event->message.' '.json_encode($event->context);
    });

    $this->get('/auth/oidc/frontchannel-logout?iss='.urlencode($this->identityProvider->issuer).'&sid=leaky-sid')
        ->assertStatus(400)
        ->assertContent('The logout could not be stored.');

    expect($logged)->toHaveCount(1)
        ->and($logged[0])->toStartWith('OIDC front-channel logout could not be stored.')
        ->and($logged[0])->toContain(addslashes(QueryException::class))
        ->and($logged[0])->toContain('"code":')
        ->and(implode("\n", $logged))->not->toContain('leaky-sid')
        ->not->toContain('idp.example.com');
});

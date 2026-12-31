<?php

declare(strict_types=1);

use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\RpInitiatedLogoutService;
use Qiick\Oidc\Testing\FakeIdentityProvider;

it('builds the end session url with id_token_hint, client_id and the post-logout redirect', function (): void {
    $identityProvider = FakeIdentityProvider::fake();
    $session = sessionAfterSsoLogin($identityProvider);

    $endSessionUrl = (string) app(RpInitiatedLogoutService::class)->endSessionUrl($session);
    $parameters = queryParameters($endSessionUrl);

    expect($endSessionUrl)->toStartWith($identityProvider->issuer.'/protocol/openid-connect/logout?')
        ->and($parameters['id_token_hint'])->toBe(app(IdentitySessionService::class)->current($session)?->idToken())
        ->and($parameters['client_id'])->toBe('laravel-app')
        ->and($parameters['post_logout_redirect_uri'])->toBe('http://localhost/auth/oidc/logged-out');
});

it('uses the configured post-logout redirect uri', function (): void {
    $identityProvider = FakeIdentityProvider::fake(configOverrides: ['post_logout_redirect_uri' => 'https://app.example.com/login']);

    $parameters = queryParameters((string) app(RpInitiatedLogoutService::class)->endSessionUrl(sessionAfterSsoLogin($identityProvider)));

    expect($parameters['post_logout_redirect_uri'])->toBe('https://app.example.com/login');
});

it('returns null for a local login', function (): void {
    FakeIdentityProvider::fake();

    expect(app(RpInitiatedLogoutService::class)->endSessionUrl(browserSession()))->toBeNull();
});

it('allows the app to finish local logout when provider discovery is unavailable', function (): void {
    $identityProvider = FakeIdentityProvider::fake();
    $user = localUser();
    linkIdentity($user);
    ssoLogin($this, $identityProvider)->assertRedirect('/');
    $this->assertAuthenticatedAs($user);

    cache()->flush();
    Http::swap(new HttpFactory);
    Http::preventStrayRequests();
    Http::fake([$identityProvider->issuer.'/.well-known/openid-configuration' => Http::response([], 503)]);
    Route::middleware('web')->post('/test-logout', function (Request $request): RedirectResponse {
        $endSessionUrl = app(RpInitiatedLogoutService::class)->endSessionUrl($request->session());

        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return $endSessionUrl !== null ? redirect()->away($endSessionUrl) : redirect('/');
    });

    $this->post('/test-logout')->assertRedirect('/')
        ->assertSessionMissing(IdentitySessionService::SESSION_KEY);
    $this->assertGuest();
    Http::assertSentCount(1);
});

it('returns null when the app repository cannot build its provider settings', function (Throwable $failure): void {
    $session = sessionAfterSsoLogin(FakeIdentityProvider::fake());
    $this->mock(ProviderConfigurationRepositoryContract::class, function ($mock) use ($failure): void {
        $mock->allows('isEnabled')->andReturn(true);
        $mock->allows('configuration')->andThrow($failure);
    });

    expect(app(RpInitiatedLogoutService::class)->endSessionUrl($session))->toBeNull();
})->with([
    'incomplete settings' => fn () => new OidcNotConfiguredException('incomplete'),
    'unreadable store' => fn () => new RuntimeException('settings store down'),
]);

it('returns null when the IdP has no end session endpoint, SSO is off or the issuer changed', function (Closure $change): void {
    $identityProvider = FakeIdentityProvider::fake();
    $session = sessionAfterSsoLogin($identityProvider);

    $change($identityProvider);

    expect(app(RpInitiatedLogoutService::class)->endSessionUrl($session))->toBeNull();
})->with([
    'no end_session_endpoint' => fn (FakeIdentityProvider $identityProvider) => $identityProvider->withDiscovery(['end_session_endpoint' => null]) && cache()->flush(),
    'SSO turned off' => fn () => Config::set('oidc.enabled', false),
    'issuer changed' => fn () => FakeIdentityProvider::fake(issuer: 'https://other-idp.example.com'),
]);

it('forgets the identity on request', function (): void {
    $session = sessionAfterSsoLogin(FakeIdentityProvider::fake());

    app(IdentitySessionService::class)->forget($session);

    expect(app(IdentitySessionService::class)->current($session))->toBeNull();
});

it('still ends the SSO session at the IdP while the settings store is unreadable', function (): void {
    $identityProvider = FakeIdentityProvider::fake();
    $session = sessionAfterSsoLogin($identityProvider);
    app()->instance(SsoSettingsContract::class, Mockery::mock(SsoSettingsContract::class, static function ($mock): void {
        $mock->allows('isEnabled')->andThrow(new RuntimeException('settings store down'));
    }));

    expect((string) app(RpInitiatedLogoutService::class)->endSessionUrl($session))
        ->toStartWith($identityProvider->issuer.'/protocol/openid-connect/logout?');
});

it('leaves out a post-logout redirect uri that is not a web address', function (string $postLogoutRedirectUri): void {
    $identityProvider = FakeIdentityProvider::fake(configOverrides: ['post_logout_redirect_uri' => $postLogoutRedirectUri]);
    $session = sessionAfterSsoLogin($identityProvider);
    Log::spy();

    $parameters = queryParameters((string) app(RpInitiatedLogoutService::class)->endSessionUrl($session));

    expect($parameters)->toHaveKeys(['id_token_hint', 'client_id'])
        ->not->toHaveKey('post_logout_redirect_uri')
        ->not->toHaveKey('state');
    Log::shouldHaveReceived('warning')->once();
})->with(['javascript:alert(1)', '/bye', '//evil.example.com', 'https:///bye', 'https://', 'x-https://app.example.com', "https://app.example.com/\nbye", 'https://app.example.com\\@evil.example.com']);

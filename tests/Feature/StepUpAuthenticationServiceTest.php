<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\SsoSessionIdentityData;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Oidc\Exceptions\InvalidCallbackException;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\OidcNotConfiguredException;
use Qiick\Oidc\Services\AuthorizationCodeFlowService;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\StepUpAuthenticationService;
use Qiick\Oidc\Testing\FakeIdentityProvider;

const STEP_UP_ISSUER = 'https://idp.example.com/realms/test';
const STEP_UP_VERIFIER = 'a-code-verifier-with-at-least-43-characters-0123456789';

/**
 * @param  array<string, int|string|null>  $overrides
 * @return array<string, int|string|null>
 */
function stepUpParameters(array $overrides = []): array
{
    return [
        'state' => 'step-up-state',
        'nonce' => 'step-up-nonce',
        'code_challenge' => JWT::urlsafeB64Encode(hash('sha256', STEP_UP_VERIFIER, true)),
        'code_challenge_method' => 'S256',
        'prompt' => 'login',
        'max_age' => 0,
        ...$overrides,
    ];
}

/**
 * Runs a step-up against the fake IdP.
 *
 * @param  array<string, mixed>  $claims
 * @param  array<string, string>  $query  overrides of the authorization response
 */
function stepUp(FakeIdentityProvider $identityProvider, array $claims = [], array $query = [], string $verifier = STEP_UP_VERIFIER, string $nonce = 'step-up-nonce', string $issuer = STEP_UP_ISSUER, string $expectedSubject = 'fake-subject-1'): AuthenticatedIdentityData
{
    $service = app(StepUpAuthenticationService::class);
    $response = [...queryParameters($identityProvider->authorize($service->authorizationUrl(STEP_UP_ISSUER, stepUpParameters()), $claims)), ...$query];
    $request = browserRequest('http://localhost/auth/oidc/callback?'.http_build_query($response), browserSession());

    return $service->authenticate($request, $issuer, $expectedSubject, $response['code'], $verifier, $nonce);
}

it('sends the browser to the IdP with the caller\'s values and the client\'s own', function (): void {
    fakeProvider();

    $parameters = queryParameters(app(StepUpAuthenticationService::class)->authorizationUrl(STEP_UP_ISSUER, stepUpParameters([
        'client_id' => 'another-client',
        'redirect_uri' => 'https://evil.example.com/',
        'response_type' => 'token',
        'scope' => 'everything',
    ])));

    expect($parameters)->toMatchArray([
        'state' => 'step-up-state',
        'nonce' => 'step-up-nonce',
        'code_challenge_method' => 'S256',
        'prompt' => 'login',
        'max_age' => '0',
        'client_id' => 'laravel-app',
        'redirect_uri' => 'http://localhost/auth/oidc/callback',
        'response_type' => 'code',
        'scope' => 'openid profile email',
    ]);
});

it('refuses to start without state, nonce or an S256 challenge', function (array $overrides, string $parameter): void {
    fakeProvider();

    expect(fn () => app(StepUpAuthenticationService::class)->authorizationUrl(STEP_UP_ISSUER, stepUpParameters($overrides)))
        ->toThrow(InvalidArgumentException::class, "[{$parameter}]");
})->with([
    'no state' => [['state' => null], 'state'],
    'empty nonce' => [['nonce' => ''], 'nonce'],
    'no challenge' => [['code_challenge' => null], 'code_challenge'],
    'plain challenge' => [['code_challenge_method' => 'plain'], 'code_challenge_method'],
    'no challenge method' => [['code_challenge_method' => null], 'code_challenge_method'],
]);

it('returns who authenticated, with freshness and strength from the id_token', function (array $configOverrides): void {
    $identity = stepUp(fakeProvider($configOverrides), ['auth_time' => 1_700_000_000, 'amr' => ['pwd', 'mfa'], 'acr' => 'gold']);

    expect($identity->issuer)->toBe(STEP_UP_ISSUER)
        ->and($identity->subject)->toBe('fake-subject-1')
        ->and($identity->authTime())->toBe(1_700_000_000)
        ->and($identity->amr())->toBe(['pwd', 'mfa'])
        ->and($identity->acr())->toBe('gold')
        ->and(auth()->check())->toBeFalse();
})->with([
    'client_secret_basic' => [[]],
    'client_secret_post' => [['token_endpoint_auth_method' => 'client_secret_post']],
]);

it('refuses an answer that does not belong to this step-up', function (Closure $stepUp, string $exceptionClass): void {
    $identityProvider = fakeProvider();

    expect(fn () => $stepUp($identityProvider))->toThrow($exceptionClass);
})->with([
    'another nonce' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, nonce: 'another-nonce'), InvalidTokenException::class],
    'another verifier' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, verifier: str_repeat('x', 43)), IdentityProviderRequestException::class],
    'another response issuer' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, query: ['iss' => 'https://evil.example.com']), InvalidCallbackException::class],
    'another audience' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, ['aud' => 'another-client']), InvalidTokenException::class],
    'started for another issuer' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, issuer: 'https://old.example.com'), InvalidCallbackException::class],
    'another account' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, ['sub' => 'an-attacker-subject']), InvalidTokenException::class],
    'an account that differs in case only' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, expectedSubject: 'Fake-Subject-1'), InvalidTokenException::class],
    'no expected account' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, expectedSubject: ''), InvalidTokenException::class],
    'no code' => [fn (FakeIdentityProvider $identityProvider) => stepUp($identityProvider, query: ['code' => '']), InvalidCallbackException::class],
]);

it('does not start for another issuer or while SSO is off', function (string $issuer, bool $isEnabled): void {
    fakeProvider(['enabled' => $isEnabled]);

    expect(fn () => app(StepUpAuthenticationService::class)->authorizationUrl($issuer, stepUpParameters()))
        ->toThrow(OidcNotConfiguredException::class);
})->with([
    'another issuer' => ['https://old.example.com', true],
    'SSO off' => [STEP_UP_ISSUER, false],
]);

it('tells an SSO session from a local one', function (): void {
    $service = app(StepUpAuthenticationService::class);
    $session = sessionAfterSsoLogin(fakeProvider());

    expect($service->isSsoSession($session))->toBeTrue();

    $session->put(IdentitySessionService::SESSION_KEY, 'unreadable');
    expect($service->isSsoSession($session))->toBeFalse()
        ->and($service->isSsoSession(browserSession()))->toBeFalse();
});

it('reports pending SSO until the app consumes the challenge', function (int $secondsLater, bool $isPromoted): void {
    Date::setTestNow(Date::now()->startOfSecond());
    $service = app(StepUpAuthenticationService::class);
    $session = browserSession();
    $identity = completeLogin(fakeProvider());
    $userId = 'pending-user';

    expect($service->hasPendingSsoSession($session))->toBeFalse()
        ->and($service->hasSsoSessionState($session))->toBeFalse();
    app(IdentitySessionService::class)->rememberPending($session, $identity, $userId, 'web');

    Date::setTestNow(Date::now()->addSeconds($secondsLater));
    expect($service->hasPendingSsoSession($session))->toBeTrue()
        ->and($service->hasSsoSessionState($session))->toBeTrue()
        ->and($service->ssoSessionIdentity($session))->toBeNull();

    promoteParkedIdentity($session, $userId);

    expect($service->hasPendingSsoSession($session))->toBeFalse()
        ->and($service->hasSsoSessionState($session))->toBeTrue()
        ->and($service->isSsoSession($session))->toBe($isPromoted)
        ->and($service->ssoSessionIdentity($session) !== null)->toBe($isPromoted);
})->with([
    'last second of the challenge' => [600, true],
    'first second after expiry' => [601, false],
]);

it('returns only the stored SSO identity and timestamps for a completed login', function (?int $authTimeOffset): void {
    Date::setTestNow(Date::now()->startOfSecond());
    $callbackTime = Date::now()->getTimestamp();
    $authTime = $authTimeOffset === null ? null : $callbackTime + $authTimeOffset;
    $provider = fakeProvider();
    $identity = completeLogin($provider, ['sub' => 'sso-account', 'auth_time' => $authTime]);
    $session = browserSession();
    $service = app(StepUpAuthenticationService::class);

    expect($service->ssoSessionIdentity($session))->toBeNull();
    app(IdentitySessionService::class)->remember($session, $identity);

    Date::setTestNow(Date::now()->addSeconds(30));
    expect($service->ssoSessionIdentity($session))
        ->toEqual(new SsoSessionIdentityData($provider->issuer, 'sso-account', $callbackTime, $authTime));

    $session->put(IdentitySessionService::SESSION_KEY, 'unreadable');
    expect($service->ssoSessionIdentity($session))->toBeNull();
})->with([
    'earlier provider authentication' => [-120],
    'absent provider authentication time' => [null],
]);

it('checks an issuer against a fresh discovery document', function (): void {
    fakeProvider();
    $flow = app(AuthorizationCodeFlowService::class);
    $configuration = app(ProviderConfigurationRepositoryContract::class)->configuration();

    $flow->assertProviderIsUsable($configuration);
    $flow->assertProviderIsUsable($configuration);
    Http::assertSentCount(2);

    Config::set('oidc.http.discovery_base', 'http://169.254.169.254');
    expect(fn () => app(AuthorizationCodeFlowService::class)->assertProviderIsUsable($configuration))
        ->toThrow(IdentityProviderRequestException::class);
});

it('reports the acr the IdP returned, not the requested one', function (?string $returnedAcr): void {
    $identityProvider = fakeProvider();
    $service = app(StepUpAuthenticationService::class);
    $url = $service->authorizationUrl(STEP_UP_ISSUER, stepUpParameters(['acr_values' => 'gold']));
    expect(queryParameters($url)['acr_values'])->toBe('gold');
    $request = browserRequest($identityProvider->authorize($url, ['acr' => $returnedAcr]), browserSession());

    $identity = $service->authenticate($request, STEP_UP_ISSUER, 'fake-subject-1', (string) $request->query('code'), STEP_UP_VERIFIER, 'step-up-nonce');

    expect($identity->acr())->toBe($returnedAcr)
        ->and($identity->isRequestedAuthenticationContextMet)->toBeFalse();
})->with(['bronze', null]);

it('does not ask userinfo about another account', function (): void {
    $identityProvider = fakeProvider();

    expect(fn () => stepUp($identityProvider, ['sub' => 'an-attacker-subject']))->toThrow(InvalidTokenException::class, 'started for');
    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'userinfo'));
});

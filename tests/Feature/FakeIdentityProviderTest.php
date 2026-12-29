<?php

declare(strict_types=1);

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Qiick\Oidc\Testing\FakeIdentityProvider;

/*
 * The fake IdP ships to apps, so it must behave like a strict IdP: these
 * tests pin its token, userinfo and JWKS endpoints and its authorization
 * checks directly, without the package's client in between.
 */

const FAKE_REDIRECT_URI = 'https://app.example.com/auth/oidc/callback';

/**
 * A valid authorization URL for the fake, with $overrides applied to its
 * query (null removes a parameter).
 *
 * @param  array<string, string|null>  $overrides
 */
function fakeAuthorizationUrl(FakeIdentityProvider $identityProvider, string $codeVerifier, array $overrides = [], ?string $endpoint = null): string
{
    $parameters = array_filter([
        'response_type' => 'code',
        'client_id' => $identityProvider->clientId,
        'redirect_uri' => FAKE_REDIRECT_URI,
        'scope' => 'openid email',
        'state' => 'state-1',
        'nonce' => 'nonce-1',
        'code_challenge' => JWT::urlsafeB64Encode(hash('sha256', $codeVerifier, true)),
        'code_challenge_method' => 'S256',
        ...$overrides,
    ], fn (?string $value): bool => $value !== null);

    return ($endpoint ?? $identityProvider->issuer.'/protocol/openid-connect/auth').'?'.http_build_query($parameters);
}

/**
 * The code from a callback URL the fake built.
 */
function codeFrom(string $callbackUrl): string
{
    parse_str((string) parse_url($callbackUrl, PHP_URL_QUERY), $query);

    return is_string($query['code'] ?? null) ? $query['code'] : '';
}

/**
 * @param  array<string, string>  $form
 */
function postToken(FakeIdentityProvider $identityProvider, array $form, ?string $basicCredentials = null): Response
{
    $request = Http::asForm();

    if ($basicCredentials !== null) {
        $request = $request->withHeaders(['Authorization' => 'Basic '.base64_encode($basicCredentials)]);
    }

    return $request->post($identityProvider->issuer.'/protocol/openid-connect/token', $form);
}

/**
 * @return array<string, string>
 */
function tokenForm(string $code, string $codeVerifier, array $overrides = []): array
{
    return [
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => FAKE_REDIRECT_URI,
        'code_verifier' => $codeVerifier,
        'client_id' => 'laravel-app',
        'client_secret' => 'fake-client-secret',
        ...$overrides,
    ];
}

beforeEach(function (): void {
    $this->identityProvider = FakeIdentityProvider::fake();
    $this->codeVerifier = str_repeat('v', 43);
});

it('refuses construction and use outside the testing environment', function (Closure $useFake): void {
    $application = app();
    $application->instance('env', 'production');

    try {
        expect(fn () => $useFake($this->identityProvider))
            ->toThrow(LogicException::class, 'FakeIdentityProvider requires the testing environment.');
    } finally {
        $application->instance('env', 'testing');
    }
})->with([
    'constructor' => fn () => new FakeIdentityProvider,
    'factory' => fn () => FakeIdentityProvider::fake(),
    'base URL' => fn (FakeIdentityProvider $provider) => $provider->baseUrl(),
    'authorization' => fn (FakeIdentityProvider $provider) => $provider->authorize(fakeAuthorizationUrl($provider, str_repeat('v', 43))),
    'signing' => fn (FakeIdentityProvider $provider) => $provider->sign(['sub' => 'user']),
    'ID token claims' => fn (FakeIdentityProvider $provider) => $provider->idTokenClaims(),
    'logout token claims' => fn (FakeIdentityProvider $provider) => $provider->logoutTokenClaims(),
    'key rotation' => fn (FakeIdentityProvider $provider) => $provider->rotateSigningKey(),
    'discovery override' => fn (FakeIdentityProvider $provider) => $provider->withDiscovery([]),
    'token response modifier' => fn (FakeIdentityProvider $provider) => $provider->modifyTokenResponseUsing(fn (array $response): array => $response),
    'discovery document' => fn (FakeIdentityProvider $provider) => $provider->discoveryDocument(),
    'JWKS' => fn (FakeIdentityProvider $provider) => $provider->jwks(),
    'registered HTTP stub' => fn (FakeIdentityProvider $provider) => Http::get($provider->issuer.'/unknown'),
]);

it('signs with the header a test asks for', function (array $arguments, array $expectedHeader): void {
    $identityProvider = FakeIdentityProvider::fake();
    [$encodedHeader] = explode('.', $identityProvider->sign(['sub' => 'user'], ...$arguments));

    expect(json_decode(JWT::urlsafeB64Decode($encodedHeader), true, flags: JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing(array_filter([...$expectedHeader, 'alg' => 'RS256', 'kid' => $expectedHeader['kid'] ?? $identityProvider->jwks()['keys'][0]['kid']], fn (mixed $value): bool => $value !== false));
})->with([
    'default type' => [[], ['typ' => 'JWT']],
    'null value next to the default type' => [['header' => ['cty' => null]], ['typ' => 'JWT', 'cty' => null]],
    'no type' => [['isTypeOmitted' => true], []],
    'no type and no key id' => [['isTypeOmitted' => true, 'isKeyIdOmitted' => true], ['kid' => false]],
]);

it('returns the callback URL with a fresh code and the state', function (): void {
    $callbackUrl = $this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier));

    expect($callbackUrl)->toStartWith(FAKE_REDIRECT_URI.'?code=')
        ->and($callbackUrl)->toEndWith('&state=state-1')
        ->and(codeFrom($callbackUrl))->toMatch('/^[0-9a-f]{32}$/');
});

it('refuses an authorization request a strict IdP would refuse', function (array $overrides, ?string $endpoint, string $requirement): void {
    $this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier, $overrides, $endpoint));
})->throws(RuntimeException::class)->with([
    'other endpoint' => [[], 'https://idp.example.com/realms/test/protocol/openid-connect/other', 'authorization endpoint'],
    'endpoint without a query' => [[], 'https://idp.example.com/realms/test/protocol/openid-connect/authorize', 'authorization endpoint'],
    'implicit flow' => [['response_type' => 'token'], null, 'response_type=code'],
    'other client' => [['client_id' => 'other-app'], null, 'client_id'],
    'plain PKCE' => [['code_challenge_method' => 'plain'], null, 'code_challenge_method=S256'],
    'no challenge' => [['code_challenge' => null], null, 'code_challenge'],
    'no redirect URI' => [['redirect_uri' => null], null, 'redirect_uri'],
    'no openid scope' => [['scope' => 'email'], null, 'openid scope'],
]);

it('names the requirement an authorization request breaks', function (): void {
    expect(fn () => $this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier, ['scope' => 'email'])))
        ->toThrow(RuntimeException::class, 'FakeIdentityProvider: the authorization request has an invalid openid scope.');
});

it('exchanges a code once, with the PKCE verifier and the registered redirect URI', function (): void {
    $code = codeFrom($this->identityProvider->authorize(
        fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier),
        ['sub' => 'user-42', 'locale' => 'it'],
        ['phone_number' => '+0000'],
    ));

    $tokenResponse = postToken($this->identityProvider, tokenForm($code, $this->codeVerifier));
    $idTokenClaims = json_decode(JWT::urlsafeB64Decode(explode('.', $tokenResponse->json('id_token'))[1]), true);

    expect($tokenResponse->status())->toBe(200)
        ->and($tokenResponse->json('token_type'))->toBe('Bearer')
        ->and($tokenResponse->json('expires_in'))->toBe(300)
        ->and($tokenResponse->json('access_token'))->toMatch('/^[0-9a-f]{32}$/')
        ->and($idTokenClaims['nonce'])->toBe('nonce-1')
        ->and($idTokenClaims['sub'])->toBe('user-42')
        ->and($this->identityProvider->tokenRequestCount)->toBe(1);

    $userinfoResponse = Http::withToken($tokenResponse->json('access_token'))->get($this->identityProvider->issuer.'/protocol/openid-connect/userinfo');

    expect($userinfoResponse->json())->toBe([
        'sub' => 'user-42',
        'email' => 'sso.user@example.com',
        'email_verified' => true,
        'name' => 'Sso User',
        'given_name' => 'Sso',
        'family_name' => 'User',
        'phone_number' => '+0000',
    ])->and($this->identityProvider->userinfoRequestCount)->toBe(1)
        ->and(postToken($this->identityProvider, tokenForm($code, $this->codeVerifier))->json())->toBe(['error' => 'invalid_grant'])
        ->and($this->identityProvider->tokenRequestCount)->toBe(2);
});

it('issues no nonce when the authorization request had none', function (): void {
    $code = codeFrom($this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier, ['nonce' => null])));

    $idToken = postToken($this->identityProvider, tokenForm($code, $this->codeVerifier))->json('id_token');

    expect(json_decode(JWT::urlsafeB64Decode(explode('.', $idToken)[1]), true))->not->toHaveKey('nonce');
});

it('refuses a code exchange a strict IdP would refuse', function (array $overrides, int $status, string $error): void {
    $code = codeFrom($this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier)));

    $response = postToken($this->identityProvider, array_filter(tokenForm($code, $this->codeVerifier, $overrides), fn (?string $value): bool => $value !== null));

    expect([$response->status(), $response->json()])->toBe([$status, ['error' => $error]]);
})->with([
    'wrong secret' => [['client_secret' => 'wrong'], 401, 'invalid_client'],
    'other client' => [['client_id' => 'other-app'], 401, 'invalid_client'],
    'unknown code' => [['code' => 'unknown'], 400, 'invalid_grant'],
    'no code' => [['code' => null], 400, 'invalid_grant'],
    'other grant type' => [['grant_type' => 'refresh_token'], 400, 'invalid_grant'],
    'other redirect URI' => [['redirect_uri' => 'https://evil.example.com/cb'], 400, 'invalid_grant'],
    'wrong verifier' => [['code_verifier' => str_repeat('w', 43)], 400, 'invalid_grant'],
    'no verifier' => [['code_verifier' => null], 400, 'invalid_grant'],
]);

it('authenticates a confidential client with HTTP Basic only when the header matches', function (string $credentials, int $status): void {
    $code = codeFrom($this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier)));
    $form = tokenForm($code, $this->codeVerifier);
    unset($form['client_id'], $form['client_secret']);

    expect(postToken($this->identityProvider, $form, $credentials)->status())->toBe($status);
})->with([
    'matching' => ['laravel-app:fake-client-secret', 200],
    'wrong secret' => ['laravel-app:wrong', 401],
]);

it('authenticates a public client by client_id alone and refuses a secret', function (?string $clientSecret, int $status): void {
    // Another issuer, so the public fake answers instead of the one from beforeEach.
    $identityProvider = FakeIdentityProvider::fake(issuer: 'https://public-idp.example.com/realms/test', clientSecret: null);
    $code = codeFrom($identityProvider->authorize(fakeAuthorizationUrl($identityProvider, $this->codeVerifier)));

    $form = tokenForm($code, $this->codeVerifier, ['client_secret' => $clientSecret]);

    expect(postToken($identityProvider, array_filter($form, fn (?string $value): bool => $value !== null))->status())->toBe($status);
})->with([
    'no secret' => [null, 200],
    'with a secret' => ['anything', 401],
]);

it('refuses userinfo without a valid bearer token', function (array $headers): void {
    $response = Http::withHeaders($headers)->get($this->identityProvider->issuer.'/protocol/openid-connect/userinfo');

    expect([$response->status(), $response->json()])->toBe([401, ['error' => 'invalid_token']]);
})->with([
    'no header' => [[]],
    'unknown token' => [['Authorization' => 'Bearer unknown']],
    'not a bearer token' => [['Authorization' => 'Basic abc']],
]);

it('accepts an issued access token only as a bearer token', function (): void {
    $code = codeFrom($this->identityProvider->authorize(fakeAuthorizationUrl($this->identityProvider, $this->codeVerifier)));
    $accessToken = postToken($this->identityProvider, tokenForm($code, $this->codeVerifier))->json('access_token');

    $response = Http::withHeaders(['Authorization' => 'Token '.$accessToken])->get($this->identityProvider->issuer.'/protocol/openid-connect/userinfo');

    expect($response->status())->toBe(401);
});

it('answers 404 on any other path', function (): void {
    $response = Http::get($this->identityProvider->issuer.'/unknown');

    expect([$response->status(), $response->json()])->toBe([404, ['error' => 'not_found']]);
});

it('counts discovery and JWKS requests from zero', function (): void {
    expect([$this->identityProvider->discoveryRequestCount, $this->identityProvider->jwksRequestCount, $this->identityProvider->tokenRequestCount, $this->identityProvider->userinfoRequestCount])
        ->toBe([0, 0, 0, 0]);

    Http::get($this->identityProvider->issuer.'/.well-known/openid-configuration');
    Http::get($this->identityProvider->issuer.'/protocol/openid-connect/certs');

    expect([$this->identityProvider->discoveryRequestCount, $this->identityProvider->jwksRequestCount])->toBe([1, 1]);
});

it('keeps every discovery override and removes a field set to null', function (): void {
    $this->identityProvider->withDiscovery(['end_session_endpoint' => null])->withDiscovery(['acr_values_supported' => ['gold']]);

    expect($this->identityProvider->discoveryDocument())->not->toHaveKey('end_session_endpoint')
        ->and($this->identityProvider->discoveryDocument()['acr_values_supported'])->toBe(['gold']);
});

it('builds id_token and logout_token claims valid for five and two minutes', function (): void {
    Date::setTestNow('2026-11-23 12:00:00');
    $now = Date::now()->getTimestamp();

    $idTokenClaims = $this->identityProvider->idTokenClaims();
    $logoutTokenClaims = $this->identityProvider->logoutTokenClaims();

    expect([$idTokenClaims['iat'], $idTokenClaims['exp'], $idTokenClaims['auth_time']])->toBe([$now, $now + 300, $now])
        ->and([$logoutTokenClaims['iat'], $logoutTokenClaims['exp']])->toBe([$now, $now + 120])
        ->and($logoutTokenClaims['jti'])->toMatch('/^[0-9a-f]{16}$/')
        ->and($logoutTokenClaims)->toMatchArray([
            'iss' => $this->identityProvider->issuer,
            'aud' => $this->identityProvider->clientId,
            'sub' => 'fake-subject-1',
            'sid' => 'fake-session-1',
        ])
        ->and(json_encode($logoutTokenClaims['events'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR))
        ->toBe('{"http://schemas.openid.net/event/backchannel-logout":{}}')
        ->and($this->identityProvider->logoutTokenClaims(['sid' => null]))->not->toHaveKey('sid');
});

it('publishes every signing key, of any type, for verification', function (): void {
    $this->identityProvider->rotateSigningKey(keyType: 'EC');
    $this->identityProvider->rotateSigningKey();

    $publishedKeys = $this->identityProvider->jwks()['keys'];

    expect(array_column($publishedKeys, 'kty'))->toBe(['RSA', 'EC', 'RSA'])
        ->and(array_unique(array_column($publishedKeys, 'use')))->toBe(['sig'])
        ->and(array_column($publishedKeys, 'alg'))->toBe(['ES256']);
});

it('pads EC coordinates that OpenSSL returns without their leading zero byte', function (): void {
    $hasPaddedX = false;
    $hasPaddedY = false;

    // About one key in 256 has a coordinate starting with a zero byte.
    for ($attempt = 0; $attempt < 5000 && ! ($hasPaddedX && $hasPaddedY); $attempt++) {
        $this->identityProvider->rotateSigningKey(isPreviousKeyRetired: true, keyType: 'EC');
        $publishedKeys = $this->identityProvider->jwks()['keys'];
        expect($publishedKeys)->toHaveCount(1);
        $publishedKey = $publishedKeys[0];
        $curveX = JWT::urlsafeB64Decode($publishedKey['x']);
        $curveY = JWT::urlsafeB64Decode($publishedKey['y']);

        expect([strlen($curveX), strlen($curveY)])->toBe([32, 32]);
        $hasPaddedX = $hasPaddedX || $curveX[0] === "\0";
        $hasPaddedY = $hasPaddedY || $curveY[0] === "\0";
    }

    expect([$hasPaddedX, $hasPaddedY])->toBe([true, true]);
});

it('publishes a standard discovery document', function (): void {
    expect($this->identityProvider->discoveryDocument())->toBe([
        'issuer' => 'https://idp.example.com/realms/test',
        'authorization_endpoint' => 'https://idp.example.com/realms/test/protocol/openid-connect/auth',
        'token_endpoint' => 'https://idp.example.com/realms/test/protocol/openid-connect/token',
        'userinfo_endpoint' => 'https://idp.example.com/realms/test/protocol/openid-connect/userinfo',
        'jwks_uri' => 'https://idp.example.com/realms/test/protocol/openid-connect/certs',
        'end_session_endpoint' => 'https://idp.example.com/realms/test/protocol/openid-connect/logout',
        'response_types_supported' => ['code'],
        'subject_types_supported' => ['public'],
        'id_token_signing_alg_values_supported' => ['RS256'],
        'code_challenge_methods_supported' => ['S256'],
        'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
        'backchannel_logout_supported' => true,
        'backchannel_logout_session_supported' => true,
    ]);
});

it('signs with 2048-bit RSA keys under kids of the form fake-key-<8 hex>, each published for signing', function (): void {
    $this->identityProvider->rotateSigningKey(keyType: 'EC');
    $this->identityProvider->rotateSigningKey();

    $publishedKeys = $this->identityProvider->jwks()['keys'];

    expect(array_column($publishedKeys, 'use'))->toBe(['sig', 'sig', 'sig'])
        ->and(array_column($publishedKeys, 'kid'))->each->toMatch('/^fake-key-[0-9a-f]{8}$/')
        ->and(strlen(JWT::urlsafeB64Decode($publishedKeys[0]['n'])))->toBe(256)
        ->and(strlen(JWT::urlsafeB64Decode($publishedKeys[2]['n'])))->toBe(256);
});

it('signs with the requested previously published key or a caller-provided private key', function (): void {
    $publishedKey = $this->identityProvider->jwks()['keys'][0];
    $this->identityProvider->rotateSigningKey();

    $token = $this->identityProvider->sign(['sub' => 'published-key'], keyId: $publishedKey['kid']);
    $header = JWT::jsonDecode(JWT::urlsafeB64Decode(explode('.', $token)[0]));

    expect($header->kid)->toBe($publishedKey['kid'])
        ->and(JWT::decode($token, JWK::parseKey($publishedKey, 'RS256'))->sub)->toBe('published-key');

    $privateKey = openssl_pkey_new(['private_key_bits' => 2048]);
    $publicKey = openssl_pkey_get_details($privateKey)['key'];
    $token = $this->identityProvider->sign(['sub' => 'external-key'], privateKey: $privateKey);

    expect(JWT::decode($token, new Key($publicKey, 'RS256'))->sub)->toBe('external-key');
});

it('applies its config overrides, flat and nested', function (): void {
    FakeIdentityProvider::fake(configOverrides: [
        'sso_only' => true,
        'roles' => ['enabled' => true, 'organisation' => 'acme'],
        'http.connect_timeout_seconds' => 3,
        'break_glass.roles' => ['owner'],
    ]);

    expect(config('oidc.sso_only'))->toBeTrue()
        ->and(config('oidc.roles'))->toBe(['enabled' => true, 'organisation' => 'acme'])
        ->and(config('oidc.http.connect_timeout_seconds'))->toBe(3)
        ->and(config('oidc.break_glass.roles'))->toBe(['owner'])
        ->and(config('oidc.break_glass.query_parameter'))->toBe('local');
});

it('refuses an override that uses a config name removed in 1.0, flat or nested', function (array $configOverrides, string $message): void {
    expect(fn () => FakeIdentityProvider::fake(configOverrides: $configOverrides))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'removed' => [['remember' => true], 'oidc.remember was removed'],
    'flat' => [['only' => true], 'oidc.only was renamed to oidc.sso_only'],
    'dotted' => [['id_token.leeway' => 0], 'oidc.id_token.leeway was renamed to oidc.id_token.leeway_seconds'],
    'nested' => [['roles' => ['organization' => 'acme']], 'oidc.roles.organization was renamed to oidc.roles.organisation'],
]);

it('preserves unescaped slashes in both JWT segments when signing with a null type', function (): void {
    $token = $this->identityProvider->sign(
        ['iss' => $this->identityProvider->issuer],
        ['typ' => null, 'cty' => 'application/json'],
        isKeyIdOmitted: true,
    );
    [$encodedHeader, $encodedClaims] = explode('.', $token);
    $publishedKey = $this->identityProvider->jwks()['keys'][0];

    expect(JWT::urlsafeB64Decode($encodedHeader))->toBe('{"typ":null,"cty":"application/json","alg":"RS256"}')
        ->and(JWT::urlsafeB64Decode($encodedClaims))->toBe('{"iss":"https://idp.example.com/realms/test"}')
        ->and(JWT::decode($token, JWK::parseKey($publishedKey, 'RS256'))->iss)->toBe($this->identityProvider->issuer);
});

it('keeps php-jwt\'s check for a non-numeric exp when signing', function (): void {
    $this->identityProvider->sign($this->identityProvider->logoutTokenClaims(['exp' => 'soon']), ['typ' => 'logout+jwt']);
})->throws(UnexpectedValueException::class, 'exp must be a number');

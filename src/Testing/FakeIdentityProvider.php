<?php

declare(strict_types=1);

namespace Qiick\Oidc\Testing;

use Closure;
use Firebase\JWT\JWT;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use LogicException;
use OpenSSLAsymmetricKey;
use Qiick\Oidc\Factories\OidcOutboundStackFactory;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Services\BackChannelLogoutService;
use Qiick\Oidc\Services\DiscoveryService;
use Qiick\Outbound\Contracts\HostResolverContract;
use Qiick\Outbound\Testing\FakeHostResolver;
use RuntimeException;

/**
 * An in-memory OpenID Provider for tests, in this package and in the apps
 * that use it. It needs no network: discovery, JWKS and the token endpoint
 * are served through Http::fake(), and the browser step is a method call.
 * Laravel must be running in its testing environment to use it.
 *
 *     $identityProvider = FakeIdentityProvider::fake();
 *     $callbackUrl = $identityProvider->authorize($this->get('/auth/oidc/redirect')->headers->get('Location'));
 *     $this->get($callbackUrl);
 *
 * It behaves like a strict IdP: authorize() checks the client id, redirect URI
 * and PKCE challenge method; the token endpoint checks the code (one use), the
 * redirect URI, the PKCE verifier and the client secret. id_tokens are signed
 * RS256 with a key generated per instance, so nothing secret is committed.
 */
final class FakeIdentityProvider
{
    public int $discoveryRequestCount;

    public int $jwksRequestCount;

    public int $tokenRequestCount;

    public int $userinfoRequestCount;

    /**
     * Signing keys by `kid`. The newest one signs; older ones stay published
     * until removed, like an IdP during key rotation.
     *
     * @var array<string, OpenSSLAsymmetricKey>
     */
    private array $signingKeys = [];

    private string $currentKeyId;

    /**
     * @var array<string, array{redirect_uri: string, code_challenge: string, nonce: ?string, claims: array<string, mixed>, userinfo_claims: array<string, mixed>}>
     */
    private array $issuedCodes = [];

    /**
     * Userinfo responses by access token.
     *
     * @var array<string, array<string, mixed>>
     */
    private array $issuedAccessTokens = [];

    /**
     * @var array<string, mixed>
     */
    private array $discoveryOverrides = [];

    /**
     * @var (Closure(array<string, mixed>): array<string, mixed>)|null
     */
    private ?Closure $tokenResponseModifier = null;

    public function __construct(
        public readonly string $issuer = 'https://idp.example.com/realms/test',
        public readonly string $clientId = 'laravel-app',
        public readonly ?string $clientSecret = 'fake-client-secret',
    ) {
        self::ensureTestingEnvironment();

        $this->discoveryRequestCount = 0;
        $this->jwksRequestCount = 0;
        $this->tokenRequestCount = 0;
        $this->userinfoRequestCount = 0;
        $this->rotateSigningKey();
    }

    /**
     * Serves the fake through Http::fake() and points `config('oidc')` at it.
     * The IdP transport validates the supplied DNS answers with its usual guard.
     * By default the fake issuer's host resolves to a fixed public address.
     *
     * @param  array<string, mixed>  $configOverrides  extra `oidc.*` config keys (without the prefix)
     */
    public static function fake(
        string $issuer = 'https://idp.example.com/realms/test',
        string $clientId = 'laravel-app',
        ?string $clientSecret = 'fake-client-secret',
        array $configOverrides = [],
        ?HostResolverContract $hostResolver = null,
    ): self {
        $identityProvider = new self($issuer, $clientId, $clientSecret);

        Config::set('oidc.enabled', true);
        Config::set('oidc.issuer', $issuer);
        Config::set('oidc.client_id', $clientId);
        Config::set('oidc.client_secret', $clientSecret);

        foreach ($configOverrides as $key => $value) {
            $override = [];
            Arr::set($override, $key, $value);
            OidcServiceProvider::refuseRemovedKeys($override);
            Config::set("oidc.{$key}", $value);
        }

        $host = (string) parse_url($issuer, PHP_URL_HOST);
        $hostResolver ??= (new FakeHostResolver)->with($host, ['93.184.215.14']);

        // Scope the fake resolver to OIDC's private binding — never the shared
        // outbound HostResolverContract / RemoteUrlGuard / PinnedHttpClient singletons.
        app()->instance(OidcOutboundStackFactory::HostResolverBinding, $hostResolver);

        Http::fake([$identityProvider->baseUrl().'/*' => fn (HttpRequest $request): PromiseInterface => $identityProvider->handle($request)]);

        return $identityProvider;
    }

    public function baseUrl(): string
    {
        self::ensureTestingEnvironment();

        $scheme = parse_url($this->issuer, PHP_URL_SCHEME);
        $host = parse_url($this->issuer, PHP_URL_HOST);

        return "{$scheme}://{$host}";
    }

    /**
     * Plays the browser step: validates the authorization request and returns
     * the redirect URI with `code` and `state`, as the IdP would after login.
     *
     * @param  array<string, mixed>  $claims  id_token claims for this login (overrides the defaults)
     * @param  array<string, mixed>  $userinfoClaims  userinfo claims for this login, on top of the id_token's `sub` and profile claims
     */
    public function authorize(string $authorizationUrl, array $claims = [], array $userinfoClaims = []): string
    {
        self::ensureTestingEnvironment();

        parse_str((string) parse_url($authorizationUrl, PHP_URL_QUERY), $parameters);
        $redirectUri = $this->stringParameter($parameters, 'redirect_uri');
        $codeChallenge = $this->stringParameter($parameters, 'code_challenge');

        $this->expect(str_starts_with($authorizationUrl, $this->issuer.'/protocol/openid-connect/auth?'), 'authorization endpoint');
        $this->expect($this->stringParameter($parameters, 'response_type') === 'code', 'response_type=code');
        $this->expect($this->stringParameter($parameters, 'client_id') === $this->clientId, 'client_id');
        $this->expect($this->stringParameter($parameters, 'code_challenge_method') === 'S256', 'code_challenge_method=S256');
        $this->expect($codeChallenge !== null, 'code_challenge');
        $this->expect($redirectUri !== null, 'redirect_uri');
        $this->expect(in_array('openid', explode(' ', (string) $this->stringParameter($parameters, 'scope')), true), 'openid scope');

        $code = bin2hex(random_bytes(16));
        $this->issuedCodes[$code] = [
            'redirect_uri' => (string) $redirectUri,
            'code_challenge' => (string) $codeChallenge,
            'nonce' => $this->stringParameter($parameters, 'nonce'),
            'claims' => $claims,
            'userinfo_claims' => $userinfoClaims,
        ];

        return $redirectUri.'?'.http_build_query(['code' => $code, 'state' => $this->stringParameter($parameters, 'state')]);
    }

    /**
     * Signs arbitrary claims, for tests of tokens the IdP should never issue.
     * Signs with the current key unless $keyId or $privateKey says otherwise.
     * The header has `typ: JWT` unless $header sets another value (null writes
     * JSON null) or $isTypeOmitted leaves the member out entirely.
     *
     * @param  array<string, mixed>  $claims
     * @param  array<string, string|list<string>|null>  $header  extra JOSE header fields
     */
    public function sign(
        array $claims,
        array $header = [],
        ?string $keyId = null,
        ?OpenSSLAsymmetricKey $privateKey = null,
        bool $isKeyIdOmitted = false,
        string $algorithm = 'RS256',
        bool $isTypeOmitted = false,
    ): string {
        self::ensureTestingEnvironment();

        $keyId ??= $this->currentKeyId;
        $privateKey ??= $this->signingKeys[$keyId];
        $encodableHeader = array_filter($header, fn (mixed $value): bool => $value !== null);

        // php-jwt keeps its encode-time checks (numeric `exp`, `iat`, `nbf`); it cannot omit `typ` or write a null.
        if (! $isTypeOmitted && $encodableHeader === $header) {
            return JWT::encode($claims, $privateKey, $algorithm, $isKeyIdOmitted ? null : $keyId, $encodableHeader);
        }

        $header = ['typ' => 'JWT', ...$header, 'alg' => $algorithm, ...($isKeyIdOmitted ? [] : ['kid' => $keyId])];

        if ($isTypeOmitted) {
            unset($header['typ']);
        }

        $signingInput = JWT::urlsafeB64Encode(json_encode($header, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR))
            .'.'.JWT::urlsafeB64Encode(json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        return $signingInput.'.'.JWT::urlsafeB64Encode(JWT::sign($signingInput, $privateKey, $algorithm));
    }

    /**
     * Valid id_token claims for this client; override any of them.
     *
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    public function idTokenClaims(array $overrides = []): array
    {
        self::ensureTestingEnvironment();

        $now = Date::now()->getTimestamp();

        return [
            'iss' => $this->issuer,
            'sub' => 'fake-subject-1',
            'aud' => $this->clientId,
            'iat' => $now,
            'exp' => $now + 300,
            'auth_time' => $now,
            'sid' => 'fake-session-1',
            'email' => 'sso.user@example.com',
            'email_verified' => true,
            'name' => 'Sso User',
            'given_name' => 'Sso',
            'family_name' => 'User',
            ...$overrides,
        ];
    }

    /**
     * Valid back-channel logout_token claims for this client (Back-Channel
     * Logout 1.0, 2.4); sign them with sign() and POST them to the app.
     *
     * @param  array<string, mixed>  $overrides  null removes a claim
     * @return array<string, mixed>
     */
    public function logoutTokenClaims(array $overrides = []): array
    {
        self::ensureTestingEnvironment();

        $now = Date::now()->getTimestamp();
        $claims = [
            'iss' => $this->issuer,
            'aud' => $this->clientId,
            'iat' => $now,
            'exp' => $now + 120,
            'jti' => bin2hex(random_bytes(8)),
            'sub' => 'fake-subject-1',
            'sid' => 'fake-session-1',
            'events' => [BackChannelLogoutService::LOGOUT_EVENT => new \stdClass],
            ...$overrides,
        ];

        return array_filter($claims, fn (mixed $value): bool => $value !== null);
    }

    /**
     * Starts signing with a new key and `kid`. The previous key stays in the
     * JWKS unless $isPreviousKeyRetired is true. `$keyType` is `RSA` (default)
     * or `EC`; an EC key is on `$curve`, `P-256` (ES256, default) or `P-384`
     * (ES384).
     */
    public function rotateSigningKey(bool $isPreviousKeyRetired = false, string $keyType = 'RSA', string $curve = 'P-256'): string
    {
        self::ensureTestingEnvironment();

        $openSslCurveName = $this->ecCurve($curve)['openssl'];

        if ($isPreviousKeyRetired) {
            unset($this->signingKeys[$this->currentKeyId]);
        }

        // RSA is OpenSSL's default key type; 2048 bits is the minimum the package accepts.
        $privateKey = ($keyType === 'EC'
            ? openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $openSslCurveName])
            : openssl_pkey_new(['private_key_bits' => 2048]))
            ?: throw new RuntimeException('OpenSSL could not generate a test key.');

        $this->currentKeyId = 'fake-key-'.bin2hex(random_bytes(4));
        $this->signingKeys[$this->currentKeyId] = $privateKey;

        return $this->currentKeyId;
    }

    /**
     * An EC curve the fake can sign with, by JWK `crv`: the OpenSSL curve
     * name, the JWS algorithm and the coordinate length in bytes (RFC 7518
     * §3.4 and §6.2.1.2).
     *
     * @return array{openssl: string, alg: string, bytes: int}
     */
    private function ecCurve(string $curve): array
    {
        return match ($curve) {
            'P-256' => ['openssl' => 'prime256v1', 'alg' => 'ES256', 'bytes' => 32],
            'P-384' => ['openssl' => 'secp384r1', 'alg' => 'ES384', 'bytes' => 48],
            default => throw new RuntimeException("Unsupported test curve [{$curve}]."),
        };
    }

    /**
     * @param  array<string, mixed>  $overrides  discovery fields to change or add; null removes a field
     */
    public function withDiscovery(array $overrides): self
    {
        self::ensureTestingEnvironment();

        $this->discoveryOverrides = [...$this->discoveryOverrides, ...$overrides];

        return $this;
    }

    /**
     * Lets a test change the token response, for example to send a forged id_token.
     *
     * @param  Closure(array<string, mixed>): array<string, mixed>  $modifier
     */
    public function modifyTokenResponseUsing(Closure $modifier): self
    {
        self::ensureTestingEnvironment();

        $this->tokenResponseModifier = $modifier;

        return $this;
    }

    /**
     * @return array<string, mixed>
     */
    public function discoveryDocument(): array
    {
        self::ensureTestingEnvironment();

        $document = [
            'issuer' => $this->issuer,
            'authorization_endpoint' => $this->issuer.'/protocol/openid-connect/auth',
            'token_endpoint' => $this->issuer.'/protocol/openid-connect/token',
            'userinfo_endpoint' => $this->issuer.'/protocol/openid-connect/userinfo',
            'jwks_uri' => $this->issuer.'/protocol/openid-connect/certs',
            'end_session_endpoint' => $this->issuer.'/protocol/openid-connect/logout',
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'backchannel_logout_supported' => true,
            'backchannel_logout_session_supported' => true,
            ...$this->discoveryOverrides,
        ];

        return array_filter($document, fn (mixed $value): bool => $value !== null);
    }

    /**
     * @return array{keys: list<array<string, string>>}
     */
    public function jwks(): array
    {
        self::ensureTestingEnvironment();

        $publishedKeys = [];

        foreach ($this->signingKeys as $keyId => $privateKey) {
            $details = openssl_pkey_get_details($privateKey);

            if (! is_array($details)) {
                throw new RuntimeException('OpenSSL could not read a test key.');
            }

            // Omit `alg` so the same RSA key can verify every RS* and PS256;
            // an EC key is pinned to the one algorithm its curve signs.
            if (is_array($details['ec'] ?? null)) {
                $curveX = $details['ec']['x'] ?? null;
                $curveY = $details['ec']['y'] ?? null;
                $curve = match ($details['ec']['curve_name'] ?? null) {
                    'prime256v1' => 'P-256',
                    default => 'P-384',
                };

                if (! is_string($curveX) || ! is_string($curveY)) {
                    throw new RuntimeException('OpenSSL could not read an EC test key.');
                }

                // OpenSSL may omit leading zero octets; JWK coordinates have
                // the fixed length of the curve (RFC 7518 §6.2.1.2).
                $coordinateBytes = $this->ecCurve($curve)['bytes'];
                $curveX = str_pad($curveX, $coordinateBytes, "\0", STR_PAD_LEFT);
                $curveY = str_pad($curveY, $coordinateBytes, "\0", STR_PAD_LEFT);

                $publishedKeys[] = [
                    'kty' => 'EC',
                    'use' => 'sig',
                    'alg' => $this->ecCurve($curve)['alg'],
                    'crv' => $curve,
                    'kid' => $keyId,
                    'x' => JWT::urlsafeB64Encode($curveX),
                    'y' => JWT::urlsafeB64Encode($curveY),
                ];

                continue;
            }

            $rsaDetails = is_array($details['rsa'] ?? null) ? $details['rsa'] : [];
            $modulus = $rsaDetails['n'] ?? null;
            $exponent = $rsaDetails['e'] ?? null;

            if (! is_string($modulus) || ! is_string($exponent)) {
                throw new RuntimeException('OpenSSL could not read a test key.');
            }

            $publishedKeys[] = [
                'kty' => 'RSA',
                'use' => 'sig',
                'kid' => $keyId,
                'n' => JWT::urlsafeB64Encode($modulus),
                'e' => JWT::urlsafeB64Encode($exponent),
            ];
        }

        return ['keys' => $publishedKeys];
    }

    private function handle(HttpRequest $request): PromiseInterface
    {
        self::ensureTestingEnvironment();

        $path = (string) parse_url($request->url(), PHP_URL_PATH);
        $issuerPath = (string) parse_url($this->issuer, PHP_URL_PATH);

        if ($path === $issuerPath.DiscoveryService::WELL_KNOWN_PATH) {
            $this->discoveryRequestCount++;

            return Http::response($this->discoveryDocument());
        }

        if ($path === $issuerPath.'/protocol/openid-connect/certs') {
            $this->jwksRequestCount++;

            return Http::response($this->jwks());
        }

        if ($path === $issuerPath.'/protocol/openid-connect/userinfo') {
            return $this->handleUserinfoRequest($request);
        }

        if ($path === $issuerPath.'/protocol/openid-connect/token') {
            return $this->handleTokenRequest($request);
        }

        return Http::response(['error' => 'not_found'], 404);
    }

    private function handleTokenRequest(HttpRequest $request): PromiseInterface
    {
        $this->tokenRequestCount++;
        $form = $request->data();
        $code = is_string($form['code'] ?? null) ? $form['code'] : '';
        $issuedCode = $this->issuedCodes[$code] ?? null;
        unset($this->issuedCodes[$code]);

        if (! $this->isClientAuthenticated($request, $form)) {
            return Http::response(['error' => 'invalid_client'], 401);
        }

        $codeVerifier = is_string($form['code_verifier'] ?? null) ? $form['code_verifier'] : '';
        $isCodeValid = $issuedCode !== null
            && ($form['grant_type'] ?? null) === 'authorization_code'
            && ($form['redirect_uri'] ?? null) === $issuedCode['redirect_uri']
            && hash_equals($issuedCode['code_challenge'], JWT::urlsafeB64Encode(hash('sha256', $codeVerifier, true)));

        if (! $isCodeValid) {
            return Http::response(['error' => 'invalid_grant'], 400);
        }

        $nonceClaim = $issuedCode['nonce'] === null ? [] : ['nonce' => $issuedCode['nonce']];
        $idTokenClaims = $this->idTokenClaims([...$nonceClaim, ...$issuedCode['claims']]);
        $accessToken = bin2hex(random_bytes(16));
        $this->issuedAccessTokens[$accessToken] = [
            ...array_intersect_key($idTokenClaims, array_flip(['sub', 'email', 'email_verified', 'name', 'given_name', 'family_name'])),
            ...$issuedCode['userinfo_claims'],
        ];
        $tokenResponse = [
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'id_token' => $this->sign($idTokenClaims),
        ];

        if ($this->tokenResponseModifier !== null) {
            $tokenResponse = ($this->tokenResponseModifier)($tokenResponse);
        }

        return Http::response($tokenResponse);
    }

    private function handleUserinfoRequest(HttpRequest $request): PromiseInterface
    {
        $this->userinfoRequestCount++;
        $authorizationHeader = $request->header('Authorization')[0] ?? null;
        $authorization = is_string($authorizationHeader) ? $authorizationHeader : '';
        $userinfoClaims = $this->issuedAccessTokens[substr($authorization, strlen('Bearer '))] ?? null;

        if (! str_starts_with($authorization, 'Bearer ') || $userinfoClaims === null) {
            return Http::response(['error' => 'invalid_token'], 401);
        }

        return Http::response($userinfoClaims);
    }

    /**
     * @param  array<array-key, mixed>  $form
     */
    private function isClientAuthenticated(HttpRequest $request, array $form): bool
    {
        if ($this->clientSecret === null) {
            return ($form['client_id'] ?? null) === $this->clientId && ! isset($form['client_secret']);
        }

        $expectedBasicHeader = 'Basic '.base64_encode(urlencode($this->clientId).':'.urlencode($this->clientSecret));

        if ($request->hasHeader('Authorization')) {
            return $request->header('Authorization')[0] === $expectedBasicHeader;
        }

        return ($form['client_id'] ?? null) === $this->clientId && ($form['client_secret'] ?? null) === $this->clientSecret;
    }

    /**
     * @param  array<array-key, mixed>  $parameters
     */
    private function stringParameter(array $parameters, string $name): ?string
    {
        $value = $parameters[$name] ?? null;

        return is_string($value) ? $value : null;
    }

    private static function ensureTestingEnvironment(): void
    {
        if (! app()->runningUnitTests()) {
            throw new LogicException('FakeIdentityProvider requires the testing environment.');
        }
    }

    private function expect(bool $isSatisfied, string $requirement): void
    {
        if (! $isSatisfied) {
            throw new RuntimeException("FakeIdentityProvider: the authorization request has an invalid {$requirement}.");
        }
    }
}

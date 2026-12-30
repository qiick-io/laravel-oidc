<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Encryption\Encrypter;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Route;
use Qiick\Oidc\Contracts\SecondFactorChallengeContract;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\RpInitiatedLogoutService;
use Symfony\Component\HttpFoundation\Response;

/*
 * The id_token kept for RP-initiated logout is stored
 * encrypted with the app key, so a database session row never holds the raw
 * JWT. A payload that cannot be decrypted fails closed.
 */

beforeEach(function (): void {
    Route::middleware('web')->get('/probe', fn () => auth()->check() ? 'signed-in' : 'guest');
});

/**
 * The raw id_token the fake IdP issued for the last login, from the identity
 * the app can read back.
 */
function rememberedIdToken(): string
{
    return (string) app(IdentitySessionService::class)->current(session()->driver())?->idToken();
}

it('stores the id_token encrypted and reads it back in clear', function (): void {
    Config::set('session.encrypt', false);
    linkIdentity(localUser(), 'user-42');
    ssoLogin($this, fakeProvider(), ['sub' => 'user-42'])->assertRedirect('/');

    $storedPayload = session(IdentitySessionService::SESSION_KEY);
    $idToken = rememberedIdToken();

    expect($idToken)->toStartWith('eyJ')
        ->and(substr_count($idToken, '.'))->toBe(2)
        ->and($storedPayload['format_version'])->toBe(3)
        ->and($storedPayload['id_token'])->not->toBe($idToken)
        ->and($storedPayload['id_token'])->not->toContain($idToken)
        ->and(Crypt::decryptString($storedPayload['id_token']))->toBe($idToken);
});

it('sends the decrypted id_token as id_token_hint on logout', function (): void {
    linkIdentity(localUser(), 'user-42');
    ssoLogin($this, fakeProvider(), ['sub' => 'user-42'])->assertRedirect('/');

    $endSessionUrl = (string) app(RpInitiatedLogoutService::class)->endSessionUrl(session()->driver());

    expect(queryParameters($endSessionUrl)['id_token_hint'])->toBe(rememberedIdToken());
});

it('keeps the pending identity encrypted through the app challenge', function (): void {
    app()->instance(SecondFactorChallengeContract::class, new class implements SecondFactorChallengeContract
    {
        public function isRequired(Model&Authenticatable $user): bool
        {
            return true;
        }

        public function challenge(Request $request, Model&Authenticatable $user): ?Response
        {
            return new RedirectResponse('/two-factor-challenge');
        }
    });
    $user = localUser();
    linkIdentity($user);
    ssoLogin($this, fakeProvider())->assertRedirect('/two-factor-challenge');

    $pendingIdToken = session(IdentitySessionService::PENDING_SESSION_KEY)['identity']['id_token'];

    Auth::login($user);

    expect(substr_count($pendingIdToken, '.'))->not->toBe(2)
        ->and(Crypt::decryptString($pendingIdToken))->toBe(rememberedIdToken())
        ->and(Crypt::decryptString(session(IdentitySessionService::SESSION_KEY)['id_token']))->toBe(rememberedIdToken());
});

it('ends a session whose stored id_token cannot be decrypted', function (mixed $storedIdToken): void {
    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession([IdentitySessionService::SESSION_KEY => [
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'user-42',
            'session_id' => 'sid-1',
            'id_token' => $storedIdToken,
            'authenticated_at' => time(),
            'format_version' => 2,
        ]])
        ->get('/probe')
        ->assertSeeText('guest');
})->with([
    'tampered ciphertext' => fn () => substr(Crypt::encryptString('header.payload.signature'), 0, -4).'AAAA',
    'raw JWT under version 2' => ['header.payload.signature'],
    'not a string' => [['header.payload.signature']],
]);

it('still reads a version 1 session written by beta.6 with the raw id_token', function (): void {
    fakeProvider();
    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession([IdentitySessionService::SESSION_KEY => [
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'user-42',
            'session_id' => 'sid-1',
            'id_token' => 'header.payload.signature',
            'authenticated_at' => time(),
            'format_version' => 1,
        ]])
        ->get('/probe')
        ->assertSeeText('signed-in');

    expect(app(IdentitySessionService::class)->current(session()->driver())?->idToken())->toBe('header.payload.signature');
});

it('re-encrypts a version 1 pending identity from beta.6 when the challenge promotes it', function (): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::PENDING_SESSION_KEY, [
        'user_id' => 7,
        'guard' => 'web',
        'expires_at' => time() + 60,
        'identity' => [
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'user-42',
            'id_token' => 'header.payload.signature',
            'authenticated_at' => time(),
            'format_version' => 1,
        ],
    ]);

    promoteParkedIdentity($session, 7);
    $storedPayload = $session->get(IdentitySessionService::SESSION_KEY);

    expect($storedPayload['format_version'])->toBe(3)
        ->and(Crypt::decryptString($storedPayload['id_token']))->toBe('header.payload.signature')
        ->and(app(IdentitySessionService::class)->current($session)?->idToken())->toBe('header.payload.signature');
});

it('reads no identity from a version 2 payload whose id_token is not a string', function (): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::SESSION_KEY, [
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'user-42',
        'id_token' => ['not', 'a', 'string'],
        'authenticated_at' => time(),
        'format_version' => 2,
    ]);

    expect(app(IdentitySessionService::class)->current($session))->toBeNull();
});

it('upgrades a version 1 session to version 3 the first time it is read', function (): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::SESSION_KEY, [
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'user-42',
        'id_token' => 'header.payload.signature',
        'authenticated_at' => time(),
        'format_version' => 1,
    ]);

    app(IdentitySessionService::class)->current($session);
    $storedPayload = $session->get(IdentitySessionService::SESSION_KEY);

    expect($storedPayload['format_version'])->toBe(3)
        ->and(Crypt::decryptString($storedPayload['id_token']))->toBe('header.payload.signature');
});

it('ends the session when the pending identity no longer reads at promotion', function (): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::PENDING_SESSION_KEY, [
        'user_id' => 7,
        'guard' => 'web',
        'expires_at' => time() + 60,
        'identity' => [
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'user-42',
            'id_token' => 'encrypted-with-an-old-app-key',
            'authenticated_at' => time(),
            'format_version' => 2,
        ],
    ]);

    promoteParkedIdentity($session, 7);

    // A stored but unreadable identity is what makes the middleware end the session.
    expect($session->has(IdentitySessionService::SESSION_KEY))->toBeTrue()
        ->and(app(IdentitySessionService::class)->current($session))->toBeNull();

    $this->actingAs(new GenericUser(['id' => 7, 'remember_token' => null]))
        ->withSession([IdentitySessionService::SESSION_KEY => $session->get(IdentitySessionService::SESSION_KEY)])
        ->get('/probe')
        ->assertSeeText('guest');
});

it('reads a version 2 session side by side and upgrades it to version 3 with its cipher', function (): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::SESSION_KEY, [
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'user-42',
        'id_token' => Crypt::encryptString('header.payload.signature'),
        'authenticated_at' => time(),
        'format_version' => 2,
    ]);

    expect(app(IdentitySessionService::class)->current($session)?->idToken())->toBe('header.payload.signature');

    $storedPayload = $session->get(IdentitySessionService::SESSION_KEY);

    expect($storedPayload['format_version'])->toBe(3)
        ->and($storedPayload['id_token_cipher'])->toBe(strtolower((string) config('app.cipher')))
        ->and(Crypt::decryptString($storedPayload['id_token']))->toBe('header.payload.signature');
});

it('fails closed on a version 3 id_token whose cipher is missing, unknown or no longer app.cipher', function (mixed $storedCipher): void {
    $session = session()->driver();
    $session->put(IdentitySessionService::SESSION_KEY, [
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'user-42',
        'id_token' => Crypt::encryptString('header.payload.signature'),
        'id_token_cipher' => $storedCipher,
        'authenticated_at' => time(),
        'format_version' => 3,
    ]);

    expect(app(IdentitySessionService::class)->current($session))->toBeNull();
})->with([
    'missing' => [null],
    'unknown' => ['rot13'],
    'another cipher than app.cipher' => ['aes-256-gcm'],
]);

it('ends the SSO session after an app.cipher change', function (): void {
    Config::set('app.cipher', 'aes-256-cbc');
    $storedPayload = (new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'user-42',
        sessionId: 'sid-1',
        idToken: 'header.payload.signature',
        authenticatedAt: time(),
    ))->toArray();

    Config::set('app.cipher', 'aes-256-gcm');

    $this->actingAs(new GenericUser(['id' => 1, 'remember_token' => null]))
        ->withSession([IdentitySessionService::SESSION_KEY => $storedPayload])
        ->get('/probe')
        ->assertSeeText('guest');
});

// Used only here: other tests' datasets with the usual token sit in the stack trace.
const DUMP_TEST_ID_TOKEN = 'dump-header.dump-payload.dump-signature';

it('never shows the id_token of a remembered session in dumps, exports, logs or stack traces', function (): void {
    $identity = new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'user-42',
        sessionId: 'sid-1',
        idToken: DUMP_TEST_ID_TOKEN,
        authenticatedAt: time(),
    );

    foreach (accidentalOutputsOf($identity) as $output) {
        expect($output)->not->toContain(DUMP_TEST_ID_TOKEN);
    }

    expect($identity->idToken())->toBe(DUMP_TEST_ID_TOKEN)
        ->and(IdentitySessionData::fromArray($identity->toArray())?->idToken())->toBe(DUMP_TEST_ID_TOKEN);
});

it('keeps the id_token out of the stack trace when the session cannot be encrypted', function (): void {
    // CI may run with the production default, which drops trace arguments and would hide a leak.
    ini_set('zend.exception_ignore_args', '0');
    app()->instance('encrypter', new class(random_bytes(32), 'aes-256-cbc') extends Encrypter
    {
        public function encrypt(#[SensitiveParameter] $value, $serialize = true): string
        {
            throw new EncryptException('Could not encrypt the data.');
        }
    });
    Crypt::clearResolvedInstances();
    $identity = new IdentitySessionData(
        issuer: 'https://idp.example.com/realms/test',
        subject: 'user-42',
        sessionId: 'sid-1',
        idToken: DUMP_TEST_ID_TOKEN,
        authenticatedAt: time(),
    );

    try {
        $identity->toArray();
        $this->fail('The session was encrypted.');
    } catch (EncryptException $exception) {
        expect($exception->getTraceAsString().print_r($exception->getTrace(), true))->not->toContain(DUMP_TEST_ID_TOKEN);
    }
});

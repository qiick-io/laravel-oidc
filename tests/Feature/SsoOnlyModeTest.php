<?php

declare(strict_types=1);

use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Validated;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Sleep;
use Illuminate\Validation\ValidationException;
use Qiick\Oidc\Contracts\BreakGlassPolicyContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Listeners\EnforceSsoOnlyListener;
use Qiick\Oidc\Listeners\RecordFortifySecondFactorListener;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\LocalLoginUserProviderService;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;
use Qiick\Oidc\Services\SsoOnlyModeService;
use Qiick\Oidc\Tests\Support\PackageTestCase;
use Qiick\Oidc\Tests\Support\UserWithRoles;

/**
 * @param  list<string>  $roles
 */
function userWithRoles(string $email, array $roles = [], bool $hasConfirmedSecondFactor = false): UserWithRoles
{
    UserWithRoles::$rolesByEmail[$email] = $roles;

    return UserWithRoles::query()->forceCreate([
        'name' => 'User',
        'email' => $email,
        'password' => Hash::make('correct-password'),
        'two_factor_secret' => $hasConfirmedSecondFactor ? 'encrypted-secret' : null,
        'two_factor_confirmed_at' => $hasConfirmedSecondFactor ? Date::now() : null,
    ]);
}

function ssoOnly(): SsoOnlyModeService
{
    return app(SsoOnlyModeService::class);
}

beforeEach(function (): void {
    Schema::table('users', function (Blueprint $table): void {
        $table->text('two_factor_secret')->nullable();
        $table->timestamp('two_factor_confirmed_at')->nullable();
    });
    Config::set('auth.providers.users.model', UserWithRoles::class);
    UserWithRoles::$rolesByEmail = [];
    $this->identityProvider = fakeProvider(['sso_only' => true]);
});

it('is active only while SSO itself is configured, so turning SSO off never locks anyone out', function (): void {
    expect(ssoOnly()->isActive())->toBeTrue();

    Config::set('oidc.enabled', false);
    expect(ssoOnly()->isActive())->toBeFalse()
        ->and(ssoOnly()->canUseLocalLogin(userWithRoles('ada@example.com')))->toBeTrue();

    Config::set('oidc.enabled', true);
    Config::set('oidc.sso_only', false);
    expect(ssoOnly()->isActive())->toBeFalse();
});

it('keeps local login only for break-glass accounts', function (array $roles, bool $hasConfirmedSecondFactor, bool $canUseLocalLogin): void {
    expect(ssoOnly()->canUseLocalLogin(userWithRoles('user@example.com', $roles, $hasConfirmedSecondFactor)))->toBe($canUseLocalLogin);
})->with([
    'regular user' => [['admin'], true, false],
    'super-admin with confirmed 2FA' => [['super-admin'], true, true],
    'super-admin without 2FA' => [['super-admin'], false, false],
]);

it('accepts a break-glass account without 2FA only when configured', function (): void {
    Config::set('oidc.break_glass.require_two_factor', false);

    expect(ssoOnly()->canUseLocalLogin(userWithRoles('owner@example.com', ['super-admin'])))->toBeTrue();
});

it('accepts other break-glass roles when configured', function (): void {
    Config::set('oidc.break_glass.roles', ['owner']);

    expect(ssoOnly()->canUseLocalLogin(userWithRoles('owner@example.com', ['owner'], true)))->toBeTrue()
        ->and(ssoOnly()->canUseLocalLogin(userWithRoles('root@example.com', ['super-admin'], true)))->toBeFalse();
});

it('refuses password logins through Auth::attempt() for everyone but break-glass accounts', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    userWithRoles('owner@example.com', ['super-admin'], true);

    expect(Auth::attempt(['email' => 'ada@example.com', 'password' => 'correct-password']))->toBeFalse()
        ->and(Auth::check())->toBeFalse()
        ->and(Auth::attempt(['email' => 'owner@example.com', 'password' => 'correct-password']))->toBeTrue();
});

it('refuses logins that bypass Auth::attempt(), as Fortify callbacks and passkeys do, and leaves nothing behind', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $user->forceFill(['remember_token' => 'old-token'])->save();
    $guard = Auth::guard();

    expect(fn () => Auth::login($user, remember: true))
        ->toThrow(ValidationException::class, 'These credentials do not match our records.')
        ->and(Auth::check())->toBeFalse()
        ->and(session()->has($guard->getName()))->toBeFalse()
        ->and(Cookie::queued($guard->getRecallerName())?->getExpiresTime())->toBeLessThan(time())
        ->and($user->fresh()?->getRememberToken())->not->toBe('old-token');

    Auth::login(userWithRoles('owner@example.com', ['super-admin'], true));
    expect(Auth::user()?->getAuthIdentifier())->not->toBeNull();
});

it('signs out a remember-me login in SSO-only mode instead of restoring the session', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $user->forceFill(['remember_token' => 'old-token'])->save();
    $guard = Auth::guard();
    $guard->setRequest(Request::create('/', cookies: [
        $guard->getRecallerName() => $user->getKey().'|old-token|'.$user->getAuthPassword(),
    ]));

    expect($guard->user())->toBeNull()
        ->and($user->fresh()?->getRememberToken())->not->toBe('old-token');
});

it('still refuses a local login that switches away from a user restored by a remember-me cookie', function (): void {
    $owner = userWithRoles('owner@example.com', ['super-admin'], true);
    $owner->forceFill(['remember_token' => 'owner-token'])->save();
    $guard = Auth::guard();
    $guard->setRequest(Request::create('/', cookies: [
        $guard->getRecallerName() => $owner->getKey().'|owner-token|'.$owner->getAuthPassword(),
    ]));
    expect($guard->user()?->getAuthIdentifier())->toBe($owner->getKey());

    expect(fn () => Auth::login(userWithRoles('ada@example.com', ['admin'])))->toThrow(ValidationException::class)
        ->and(Auth::user())->toBeNull()
        ->and($owner->fresh()?->getRememberToken())->toBe('owner-token');
});

it('rolls back the login and lets the error through when deciding fails', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    app()->bind(BreakGlassPolicyContract::class, fn () => new class implements BreakGlassPolicyContract
    {
        public function isBreakGlassAccount(Authenticatable $user): bool
        {
            throw new RuntimeException('Role store unavailable.');
        }
    });
    Route::middleware('web')->post('/sign-in-for-test', fn () => Auth::login($user));

    $this->post('/sign-in-for-test')->assertServerError();

    expect(session()->has(Auth::guard()->getName()))->toBeFalse()
        ->and(Auth::user())->toBeNull();
});

it('rolls back the login when the break-glass policy cannot even be built', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    app()->bind(BreakGlassPolicyContract::class, fn () => throw new RuntimeException('Policy binding broken.'));
    Route::middleware('web')->post('/sign-in-for-test', fn () => Auth::login($user));
    Route::middleware('web')->get('/probe', fn () => Auth::check() ? 'signed-in' : 'guest');

    $this->post('/sign-in-for-test')->assertServerError();
    Auth::forgetGuards();

    expect(session()->has(Auth::guard()->getName()))->toBeFalse();
    $this->get('/probe')->assertSeeText('guest');
});

it('keeps the SSO session of one guard covered by logout when a local login on another guard is refused', function (): void {
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
    linkIdentity(userWithRoles('ada@example.com', ['admin']));
    $localUser = userWithRoles('grace@example.com', ['admin'], true);
    Route::middleware('web')->post('/admin-sign-in', fn () => Auth::guard('admin')->login($localUser));
    Route::middleware('web')->get('/probe', fn () => Auth::guard('web')->check() ? 'signed-in' : 'guest');

    ssoLogin($this, $this->identityProvider)->assertRedirect('/');
    $this->post('/admin-sign-in')->assertRedirect();

    expect(session()->has(IdentitySessionService::SESSION_KEY))->toBeTrue()
        ->and(session()->has(Auth::guard('admin')->getName()))->toBeFalse();
    $this->get('/probe')->assertSeeText('signed-in');

    app(SessionRevocationService::class)->revoke(new LogoutTokenData(
        issuer: $this->identityProvider->issuer,
        subject: null,
        sessionId: 'fake-session-1',
        tokenId: null,
        expiresAt: null,
        channel: LogoutTokenData::FrontChannel,
    ));
    Auth::forgetGuards();

    $this->get('/probe')->assertSeeText('guest');
});

it('signs out a refused login through a custom stateful guard too', function (): void {
    $guard = new class implements StatefulGuard
    {
        use GuardHelpers;

        public bool $hasLoggedOut = false;

        public function login(Authenticatable $user, $remember = false): void
        {
            event(new Login('custom', $user, $remember));
            $this->setUser($user);
        }

        public function logout(): void
        {
            $this->hasLoggedOut = true;
        }

        public function attempt(array $credentials = [], $remember = false): bool
        {
            return false;
        }

        public function once(array $credentials = []): bool
        {
            return false;
        }

        public function loginUsingId($id, $remember = false): Authenticatable|false
        {
            return false;
        }

        public function onceUsingId($id): Authenticatable|false
        {
            return false;
        }

        public function viaRemember(): bool
        {
            return false;
        }

        public function validate(array $credentials = []): bool
        {
            return false;
        }

        public function user(): ?Authenticatable
        {
            return $this->user;
        }
    };
    Auth::extend('custom', fn () => $guard);
    Config::set('auth.guards.custom', ['driver' => 'custom', 'provider' => 'users']);

    expect(fn () => $guard->login(userWithRoles('ada@example.com', ['admin'])))->toThrow(ValidationException::class)
        ->and($guard->hasLoggedOut)->toBeTrue();
});

/**
 * Parks an SSO identity for the user, as the callback does before the app's second factor.
 */
function parkSsoIdentity(PackageTestCase $testCase, Authenticatable $user, string $guard = 'web'): void
{
    $session = app('session.store');
    app('request')->setLaravelSession($session);
    $userId = $user->getAuthIdentifier();
    app(IdentitySessionService::class)->rememberPending($session, completeLogin($testCase->identityProvider), is_int($userId) ? $userId : (string) $userId, $guard);
}

function passFortifySecondFactor(Authenticatable $user): void
{
    event(RecordFortifySecondFactorListener::FORTIFY_EVENT, [(object) ['user' => $user]]);
}

it('completes a parked SSO login when Fortify reports the passed second factor', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    parkSsoIdentity($this, $user);
    passFortifySecondFactor($user);

    Auth::login($user);

    expect(Auth::check())->toBeTrue()
        ->and(app(IdentitySessionService::class)->current(app('session.store')))->not->toBeNull()
        ->and(app(SsoLoginAuthorizationService::class)->hasPromotedPendingSsoIdentity('web', $user))->toBeTrue();
});

it('leaves the session identity alone when a login with an unreadable parked identity is refused', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $session = app('session.store');
    app('request')->setLaravelSession($session);
    $session->put(IdentitySessionService::SESSION_KEY, ['existing' => 'sso-identity-of-another-guard']);
    $session->put(IdentitySessionService::PENDING_SESSION_KEY, [
        'user_id' => $user->getAuthIdentifier(),
        'guard' => 'web',
        'expires_at' => time() + 60,
        'identity' => ['format_version' => 2, 'id_token' => 'encrypted-with-an-old-app-key'],
    ]);
    passFortifySecondFactor($user);

    expect(fn () => Auth::login($user))->toThrow(ValidationException::class)
        ->and($session->get(IdentitySessionService::SESSION_KEY))->toBe(['existing' => 'sso-identity-of-another-guard'])
        ->and(app(SsoLoginAuthorizationService::class)->hasPromotedPendingSsoIdentity('web', $user))->toBeFalse();
});

it('takes a second-factor proof only for its own guard and user, and only once', function (string $case): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $authorizations = app(SsoLoginAuthorizationService::class);
    $authorizations->recordSecondFactor(
        $case === 'another guard' ? 'admin' : 'web',
        $case === 'another user' ? userWithRoles('grace@example.com', ['admin'], true) : $user,
    );

    if ($case === 'used up') {
        expect($authorizations->pullSecondFactor('web', $user))->toBeTrue();
    }

    expect($authorizations->pullSecondFactor('web', $user))->toBeFalse()
        ->and($authorizations->pullCallbackLogin('web', $user))->toBeFalse();
})->with(['another user', 'another guard', 'used up']);

it('refuses a local login while an SSO identity is parked, without proof of the second factor', function (string $case): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $parkedUser = $case === 'parked for another user' ? userWithRoles('grace@example.com', ['admin'], true) : $user;

    if ($case !== 'second factor without a parked identity') {
        parkSsoIdentity($this, $parkedUser, $case === 'parked for another guard' ? 'admin' : 'web');
    }

    if ($case !== 'same user, no second factor') {
        passFortifySecondFactor($user);
    }

    expect(fn () => Auth::login($user))->toThrow(ValidationException::class)
        ->and(Auth::check())->toBeFalse()
        ->and(app(IdentitySessionService::class)->current(app('session.store')))->toBeNull()
        ->and(app(SsoLoginAuthorizationService::class)->hasPromotedPendingSsoIdentity('web', $user))->toBeFalse();
})->with([
    'same user, no second factor',
    'parked for another user',
    'parked for another guard',
    'second factor without a parked identity',
]);

it('still lets a regular user in through SSO', function (): void {
    linkIdentity(userWithRoles('ada@example.com', ['admin']));

    ssoLogin($this, $this->identityProvider)->assertRedirect('/');

    expect(Auth::check())->toBeTrue();
});

it('does not touch password logins outside SSO-only mode or with a wrong password', function (): void {
    userWithRoles('ada@example.com');

    expect(Auth::attempt(['email' => 'ada@example.com', 'password' => 'wrong-password']))->toBeFalse();

    Config::set('oidc.sso_only', false);
    expect(Auth::attempt(['email' => 'ada@example.com', 'password' => 'correct-password']))->toBeTrue();
});

it('gives the login page what it needs', function (): void {
    expect(ssoOnly()->loginOptions(Request::create('/login'))->toArray())->toBe([
        'isSsoAvailable' => true,
        'isSsoOnly' => true,
        'isPasswordLoginVisible' => false,
        'buttonLabel' => 'Sign in with SSO',
        'redirectUrl' => 'http://localhost/auth/oidc/redirect',
    ])
        ->and(ssoOnly()->loginOptions(Request::create('/login?local=1'))->isPasswordLoginVisible)->toBeTrue();

    Config::set('oidc.button_label', 'Company SSO');
    Config::set('oidc.sso_only', false);
    expect(ssoOnly()->loginOptions(Request::create('/login'))->toArray())->toMatchArray([
        'isSsoOnly' => false,
        'isPasswordLoginVisible' => true,
        'buttonLabel' => 'Company SSO',
    ]);

    Config::set('oidc.enabled', false);
    expect(ssoOnly()->loginOptions(Request::create('/login'))->toArray())->toMatchArray([
        'isSsoAvailable' => false,
        'redirectUrl' => null,
    ]);
});

it('gives a correct password the same outcome as a wrong one', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    $observe = function (string $password): array {
        $failedEvents = 0;
        Event::listen(Failed::class, function () use (&$failedEvents): void {
            $failedEvents++;
        });
        Sleep::fake();
        $isSignedIn = Auth::attempt(['email' => 'ada@example.com', 'password' => $password]);
        Event::forget(Failed::class);

        // The guard pads a failure to its full time box; a success returns early.
        return [$isSignedIn, $failedEvents, count((new ReflectionProperty(Sleep::class, 'sequence'))->getValue())];
    };

    expect($observe('correct-password'))->toBe($observe('wrong-password'))
        ->and($observe('correct-password'))->toBe([false, 1, 1]);
});

it('gives the guard its own provider back after the password check', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    $userProvider = Auth::guard()->getProvider();
    Auth::attempt(['email' => 'ada@example.com', 'password' => 'correct-password']);
    expect(Auth::guard()->getProvider())->toBe($userProvider);

    // Unknown address: no password check runs, and the next attempt must not wrap the wrapper.
    Auth::attempt(['email' => 'nobody@example.com', 'password' => 'correct-password']);
    Auth::attempt(['email' => 'nobody@example.com', 'password' => 'correct-password']);
    Auth::attempt(['email' => 'ada@example.com', 'password' => 'correct-password']);
    expect(Auth::guard()->getProvider())->toBe($userProvider);

    Config::set('oidc.sso_only', false);
    Event::dispatch(new Attempting('web', [], false));
    expect(Auth::guard()->getProvider())->toBe($userProvider);
});

it('covers the password check Fortify runs before a two-factor challenge', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    userWithRoles('owner@example.com', ['super-admin'], true);
    // Fortify is not a dependency: the class name, bound here, is what the package reacts to.
    app()->bind(EnforceSsoOnlyListener::FORTIFY_PASSWORD_CHECK, fn (): object => new stdClass);
    $check = function (string $email, string $password): bool {
        app(EnforceSsoOnlyListener::FORTIFY_PASSWORD_CHECK);
        $userProvider = Auth::guard()->getProvider();
        expect($userProvider->getModel())->toBe(UserWithRoles::class);
        $user = $userProvider->retrieveByCredentials(['email' => $email]);

        return $userProvider->validateCredentials($user, ['password' => $password]);
    };

    expect($check('ada@example.com', 'correct-password'))->toBeFalse()
        ->and($check('owner@example.com', 'wrong-password'))->toBeFalse()
        ->and($check('owner@example.com', 'correct-password'))->toBeTrue()
        ->and(Auth::guard()->getProvider())->toBeInstanceOf(EloquentUserProvider::class);
});

it('answers like a wrong password when a guard fires only the Validated event', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);

    expect(fn () => Event::dispatch(new Validated('web', $user)))
        ->toThrow(ValidationException::class, 'These credentials do not match our records.');
});

it('answers Auth::validate() and Auth::once() alike for a correct and a wrong password', function (string $method): void {
    userWithRoles('ada@example.com', ['admin'], true);
    userWithRoles('owner@example.com', ['super-admin'], true);
    $observe = function (string $email, string $password) use ($method): array {
        Auth::forgetGuards();
        Sleep::fake();
        $isAccepted = Auth::guard()->{$method}(['email' => $email, 'password' => $password]);

        return [$isAccepted, count((new ReflectionProperty(Sleep::class, 'sequence'))->getValue())];
    };

    expect($observe('ada@example.com', 'correct-password'))->toBe([false, 1])
        ->and($observe('ada@example.com', 'wrong-password'))->toBe([false, 1])
        ->and($observe('nobody@example.com', 'correct-password'))->toBe([false, 1])
        ->and($observe('owner@example.com', 'correct-password')[0])->toBeTrue();
})->with(['validate', 'once']);

it('still lets a signed-in SSO user confirm the current password', function (): void {
    $user = userWithRoles('ada@example.com', ['admin'], true);
    $userProvider = Auth::guard()->getProvider();

    expect($userProvider->validateCredentials($user, ['password' => 'correct-password']))->toBeTrue()
        ->and($userProvider->validateCredentials($user, ['password' => 'wrong-password']))->toBeFalse();
});

it('reads no SSO settings to build a guard, and leaves passwords alone while the mode is off', function (): void {
    userWithRoles('ada@example.com');
    $this->mock(SsoSettingsContract::class)->shouldNotReceive('isSsoOnlyEnabled');
    Auth::forgetGuards();
    expect(Auth::guard()->getProvider())->toBeInstanceOf(EloquentUserProvider::class);

    app()->forgetInstance(SsoSettingsContract::class);
    Config::set('oidc.sso_only', false);
    expect(Auth::validate(['email' => 'ada@example.com', 'password' => 'correct-password']))->toBeTrue();
});

it('covers a user provider that is not Eloquent through the guard events', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    Auth::provider('own-eloquent', fn () => new EloquentUserProvider(app('hash'), UserWithRoles::class));
    Config::set('auth.providers.users.driver', 'own-eloquent');
    Auth::forgetGuards();

    expect(Auth::attempt(['email' => 'ada@example.com', 'password' => 'correct-password']))->toBeFalse()
        ->and(fn () => Auth::validate(['email' => 'ada@example.com', 'password' => 'correct-password']))
        ->toThrow(ValidationException::class, 'These credentials do not match our records.');
});

it('guards the password check of the guard that fired the event, not the default one', function (): void {
    userWithRoles('ada@example.com', ['admin'], true);
    Auth::provider('own-eloquent', fn () => new EloquentUserProvider(app('hash'), UserWithRoles::class));
    Config::set('auth.providers.own', ['driver' => 'own-eloquent']);
    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'own']);

    expect(Auth::guard('admin')->attempt(['email' => 'ada@example.com', 'password' => 'correct-password']))->toBeFalse();
});

it('replaces the user provider once, and only of a session guard', function (): void {
    Config::set('auth.guards.api', ['driver' => 'token', 'provider' => 'users']);
    $tokenProvider = Auth::guard('api')->getProvider();
    Event::dispatch(new Attempting('api', [], false));
    expect(Auth::guard('api')->getProvider())->toBe($tokenProvider);

    Event::dispatch(new Attempting('web', [], false));
    $guardedProvider = Auth::guard('web')->getProvider();
    expect($guardedProvider)->toBeInstanceOf(LocalLoginUserProviderService::class);
    Event::dispatch(new Attempting('web', [], false));
    expect(Auth::guard('web')->getProvider())->toBe($guardedProvider);
});

it('passes every other call on to the user provider of the app', function (): void {
    $user = userWithRoles('ada@example.com');
    $credentials = ['email' => 'ada@example.com', 'password' => 'correct-password'];
    $appProvider = Mockery::mock(UserProvider::class);
    $appProvider->shouldReceive('retrieveById')->once()->with(7)->andReturn($user);
    $appProvider->shouldReceive('retrieveByToken')->once()->with(7, 'token')->andReturn($user);
    $appProvider->shouldReceive('retrieveByCredentials')->once()->with($credentials)->andReturn($user);
    $appProvider->shouldReceive('updateRememberToken')->once()->with($user, 'new-token');
    $appProvider->shouldReceive('rehashPasswordIfRequired')->once()->with($user, $credentials, false);
    $appProvider->shouldReceive('rehashPasswordIfRequired')->once()->with($user, $credentials, true);
    $userProvider = new LocalLoginUserProviderService($appProvider, ssoOnly(), fn () => null);

    expect($userProvider->retrieveById(7))->toBe($user)
        ->and($userProvider->retrieveByToken(7, 'token'))->toBe($user)
        ->and($userProvider->retrieveByCredentials($credentials))->toBe($user);
    $userProvider->updateRememberToken($user, 'new-token');
    $userProvider->rehashPasswordIfRequired($user, $credentials);
    $userProvider->rehashPasswordIfRequired($user, $credentials, true);
});

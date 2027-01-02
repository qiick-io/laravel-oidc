<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Qiick\Oidc\Contracts\UserProvisioningContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Events\OidcIdentityLinkedEvent;
use Qiick\Oidc\Events\OidcLoginSucceededEvent;
use Qiick\Oidc\Events\OidcLogoutReceivedEvent;
use Qiick\Oidc\Events\OidcUserProvisionedEvent;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\LoginRefusedException;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\OidcLoginService;
use Qiick\Oidc\Services\RpInitiatedLogoutService;
use Qiick\Oidc\Services\UserLinkingService;
use Qiick\Oidc\Tests\Support\CollationMatchUser;
use Qiick\Oidc\Tests\Support\SoftDeletingUser;
use Qiick\Oidc\Tests\Support\User;

beforeEach(function (): void {
    Event::fake([OidcLoginSucceededEvent::class, OidcIdentityLinkedEvent::class, OidcUserProvisionedEvent::class]);
});

/** @return array<string, mixed> */
function queuedOidcEventProperties(object $event): array
{
    return (array) unserialize(serialize($event), ['allowed_classes' => [$event::class]]);
}

it('signs in the user linked to (issuer, sub), whatever the email says', function (): void {
    $identityProvider = fakeProvider();
    $user = localUser();
    $identity = linkIdentity($user, 'user-42');

    ssoLogin($this, $identityProvider, ['sub' => 'user-42', 'email' => 'changed@elsewhere.example'])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id)
        ->and($identity->refresh()->last_login_at)->not->toBeNull()
        ->and(app(IdentitySessionService::class)->current(session()->driver())?->subject)->toBe('user-42');

    Event::assertDispatched(OidcLoginSucceededEvent::class, fn (OidcLoginSucceededEvent $event): bool => queuedOidcEventProperties($event) === ['identityPublicId' => $identity->public_id]);
});

it('uses an existing subject link without calling the configured provisioner', function (): void {
    $user = localUser();
    linkIdentity($user);
    app()->instance(UserProvisioningContract::class, Mockery::mock(UserProvisioningContract::class)->shouldNotReceive('provision')->getMock());

    ssoLogin($this, fakeProvider(['provision_users' => true]))->assertRedirect('/');

    $this->assertAuthenticatedAs($user);
});

it('lets a host resolve and provision a verified identity without a callback', function (): void {
    fakeProvider(['provision_users' => true]);
    $identity = new AuthenticatedIdentityData(
        'https://idp.example.com/realms/test',
        'new-user',
        ['email' => 'new-user@example.com', 'email_verified' => true],
        '',
        '',
        null,
    );

    $linkedIdentity = app(UserLinkingService::class)->resolve($identity);

    expect($linkedIdentity->user?->getAuthIdentifier())->toBe(User::query()->sole()->id)
        ->and($linkedIdentity->subject)->toBe($identity->subject);
});

it('refuses invalid account identifiers before the linking service queries the database', function (string $claim, string $value): void {
    fakeProvider(['auto_link' => true, 'provision_users' => true]);
    $claims = ['iss' => 'https://idp.example.com/realms/test', 'sub' => 'subject', 'email' => 'ada@example.com', 'email_verified' => true, 'sid' => null, $claim => $value];
    $identity = new AuthenticatedIdentityData($claims['iss'], $claims['sub'], $claims, '', '', $claims['sid']);
    $queries = [];
    DB::listen(function (QueryExecuted $query) use (&$queries): void {
        $queries[] = $query->sql;
    });

    expect(fn () => app(UserLinkingService::class)->resolve($identity))
        ->toThrow(InvalidTokenException::class, 'account-linking claim contains invalid characters')
        ->and($queries)->toBe([]);
})->with([
    'issuer' => ['iss', "https://idp.example.com/a\tb"],
    'subject' => ['sub', "subject\x00identifier"],
    'session id' => ['sid', "session\x7Fidentifier"],
    'email' => ['email', "\x00ada@example.com"],
    'email verification' => ['email_verified', "tr\u{0085}ue"],
]);

it('requires an ASCII local part for first-time email linking and provisioning', function (string $setting): void {
    fakeProvider([$setting => true]);
    $identity = new AuthenticatedIdentityData(
        'https://idp.example.com/realms/test',
        'new-user',
        ['email' => "\u{212A}ai@example.com", 'email_verified' => true],
        '',
        '',
        null,
    );

    expect(fn () => app(UserLinkingService::class)->resolve($identity))
        ->toThrow(LoginRefusedException::class, LoginRefusalReasonEnum::EmailMissing->message());
    expect(User::query()->count())->toBe(0)
        ->and(UserIdentity::query()->count())->toBe(0);
})->with(['auto_link', 'provision_users']);

it('regenerates the session and sets no remember cookie', function (): void {
    $identityProvider = fakeProvider();
    linkIdentity(localUser());
    $authorizationUrl = (string) $this->get('/auth/oidc/redirect')->headers->get('Location');
    $sessionIdBeforeLogin = session()->getId();

    $response = $this->get($identityProvider->authorize($authorizationUrl));

    expect(session()->getId())->not->toBe($sessionIdBeforeLogin);
    expect(collect($response->headers->getCookies())->map->getName()->filter(fn (string $name): bool => str_starts_with($name, 'remember_')))->toBeEmpty();
});

it('regenerates the session even when the host guard does not change it', function (): void {
    $provider = fakeProvider();
    $user = localUser();
    linkIdentity($user);
    $identity = completeLogin($provider);
    $session = browserSession();
    $originalSessionId = $session->getId();
    $guard = Mockery::mock(StatefulGuard::class);
    $guard->shouldReceive('login')->once()->withArgs(fn (User $signedInUser, bool $isRemembered = false): bool => $signedInUser->is($user) && ! $isRemembered);
    $auth = Mockery::mock(AuthFactory::class);
    $auth->shouldReceive('guard')->with('web')->andReturn($guard);
    app()->instance(AuthFactory::class, $auth);

    expect(app(OidcLoginService::class)->login(browserRequest('/auth/oidc/callback', $session), $identity))->toBeNull()
        ->and($session->getId())->not->toBe($originalSessionId);
});

it('refuses an unknown identity when auto-link and JIT are off, even with a matching email', function (): void {
    localUser('sso.user@example.com');

    assertRefused(ssoLogin($this, fakeProvider()), LoginRefusalReasonEnum::NoLinkedUser);
    expect(UserIdentity::query()->count())->toBe(0);
});

it('auto-links an existing user by verified email, case-insensitively', function (): void {
    $user = localUser('Ada@Example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['sub' => 'user-42', 'email' => 'ada@EXAMPLE.com'])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id)
        ->and(UserIdentity::query()->sole()->only(['user_id', 'subject', 'email_at_link']))
        ->toBe(['user_id' => $user->id, 'subject' => 'user-42', 'email_at_link' => 'ada@example.com']);

    Event::assertDispatched(OidcIdentityLinkedEvent::class, fn (OidcIdentityLinkedEvent $event): bool => queuedOidcEventProperties($event) === ['identityPublicId' => UserIdentity::query()->sole()->public_id]);
});

it('auto-links only verified local accounts when the user model requires verification', function (bool $isVerified): void {
    $verifiedUserModel = new class extends User implements MustVerifyEmail
    {
        protected $table = 'users';
    };
    config()->set('auth.providers.users.model', $verifiedUserModel::class);
    $user = localUser(attributes: ['email_verified_at' => $isVerified ? now() : null]);
    $response = ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => $user->email]);

    if ($isVerified) {
        $response->assertRedirect('/');
        expect(UserIdentity::query()->sole()->user_id)->toBe($user->id);
    } else {
        $response->assertRedirect('/login');
        expect(UserIdentity::query()->count())->toBe(0);
    }
})->with([true, false]);

it('never auto-links a local account whose email was not verified, on a model without email verification', function (): void {
    // Someone registered the address of the SSO user first and still knows its password.
    $preRegistered = localUser('victim@example.com', ['email_verified_at' => null]);
    $identityProvider = fakeProvider(['auto_link' => true, 'provision_users' => true]);

    expect($preRegistered)->not->toBeInstanceOf(MustVerifyEmail::class);
    assertRefused(ssoLogin($this, $identityProvider, ['email' => 'victim@example.com']), LoginRefusalReasonEnum::LocalEmailNotVerified);
    expect(auth()->check())->toBeFalse()
        ->and(UserIdentity::query()->count())->toBe(0)
        ->and(User::query()->count())->toBe(1);

    $preRegistered->forceFill(['email_verified_at' => now()])->save();
    ssoLogin($this, $identityProvider, ['email' => 'victim@example.com'])->assertRedirect('/');
    expect(auth()->id())->toBe($preRegistered->id);
});

it('never auto-links when the user model is stricter than email_verified_at', function (): void {
    // An app may ask for its own proof of ownership in hasVerifiedEmail(). The date alone is not enough then.
    $strictUserModel = new class extends User implements MustVerifyEmail
    {
        protected $table = 'users';

        public function hasVerifiedEmail(): bool
        {
            return false;
        }
    };
    config()->set('auth.providers.users.model', $strictUserModel::class);
    $user = localUser();

    expect($user->email_verified_at)->not->toBeNull();
    assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true, 'provision_users' => true]), ['email' => $user->email]), LoginRefusalReasonEnum::LocalEmailNotVerified);
    expect(UserIdentity::query()->count())->toBe(0)
        ->and(User::query()->count())->toBe(1);
});

it('refuses to auto-link when the user model has no verification column, also under strict models', function (): void {
    $unverifiableUserModel = new class extends User
    {
        protected $table = 'users';

        protected static function booted(): void
        {
            self::retrieved(function (self $user): void {
                $attributes = $user->getAttributes();
                unset($attributes['email_verified_at']);
                $user->setRawAttributes($attributes, sync: true);
            });
        }
    };
    config()->set('auth.providers.users.model', $unverifiableUserModel::class);
    localUser();
    Model::preventAccessingMissingAttributes();

    try {
        assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => 'ada@example.com']), LoginRefusalReasonEnum::LocalEmailNotVerified);
    } finally {
        Model::preventAccessingMissingAttributes(false);
    }

    expect(UserIdentity::query()->count())->toBe(0);
});

it('refuses an ambiguous case-insensitive email match', function (): void {
    localUser('Ada@example.com');

    try {
        localUser('ada@example.com');
    } catch (UniqueConstraintViolationException) {
        $this->markTestSkipped('This host schema enforces case-insensitive uniqueness.');
    }

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => 'ada@example.com'])->assertRedirect('/login');
    expect(UserIdentity::query()->count())->toBe(0);
});

it('reads case-insensitive email candidates in bounded pages', function (array $storedEmails, ?LoginRefusalReasonEnum $refusal): void {
    foreach ($storedEmails as $storedEmail) {
        try {
            localUser($storedEmail);
        } catch (UniqueConstraintViolationException) {
            $this->markTestSkipped('This host schema enforces case-insensitive uniqueness.');
        }
    }

    $response = null;
    $unboundedReads = unboundedReadsOf(['users'], function () use (&$response): void {
        $response = ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => 'ada@example.com']);
    });

    expect($unboundedReads)->toBe([]);

    if ($refusal !== null) {
        assertRefused($response, $refusal);

        return;
    }

    expect(UserIdentity::query()->sole()->user_id)->toBe(User::query()->sole()->id);
})->with([
    'one match' => [['ADA@example.com'], null],
    'more than one match' => [['Ada@example.com', 'ada@example.com', 'ADA@EXAMPLE.COM'], LoginRefusalReasonEnum::AmbiguousLocalEmail],
]);

it('finds a second canonical email match past the first page of scoped candidates', function (): void {
    Config::set('auth.providers.users.model', CollationMatchUser::class);
    $lowercaseEmail = 'adaexamplecom';
    $letterCount = strlen($lowercaseEmail);
    // Every other case spelling of ada@example.com: the LIKE lookup matches them all.
    $collationMatches = array_map(function (int $mask) use ($lowercaseEmail, $letterCount): array {
        $letters = implode('', array_map(fn (int $position): string => ($mask >> $position) & 1 ? strtoupper($lowercaseEmail[$position]) : $lowercaseEmail[$position], range(0, $letterCount - 1)));

        return ['name' => 'Collation match', 'email' => substr($letters, 0, 3).'@'.substr($letters, 3, 7).'.'.substr($letters, 10), 'password' => 'not-used'];
    }, range(1, pageSizeOf(Builder::class, 'lazyById')));
    localUser('ada@example.com');

    try {
        foreach (array_chunk($collationMatches, 200) as $collationMatchChunk) {
            DB::table('users')->insert($collationMatchChunk);
        }

        localUser('ADA@EXAMPLE.COM');
    } catch (UniqueConstraintViolationException) {
        $this->markTestSkipped('This host schema enforces case-insensitive uniqueness.');
    }

    addJoiningAndOrderingScope($this, CollationMatchUser::class);
    $response = null;
    $unboundedReads = unboundedReadsOf(['users'], function () use (&$response): void {
        $response = ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => 'ada@example.com']);
    });

    expect($unboundedReads)->toBe([]);
    assertRefused($response, LoginRefusalReasonEnum::AmbiguousLocalEmail);
});

it('hydrates only literal matches for a verified email containing LIKE wildcards', function (string $email, bool $isRegistered): void {
    localUser('sso.user@example.com');
    localUser('ab@example.com');
    $matchedUser = $isRegistered ? localUser(strtoupper($email)) : null;
    $hydratedEmails = [];

    User::retrieved(function (User $user) use (&$hydratedEmails): void {
        $hydratedEmails[] = $user->email;
    });

    $response = ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => $email]);

    if ($matchedUser === null) {
        assertRefused($response, LoginRefusalReasonEnum::NoLinkedUser);
        expect($hydratedEmails)->toBe([]);

        return;
    }

    $response->assertRedirect('/');
    expect(auth()->id())->toBe($matchedUser->id)
        ->and(array_unique($hydratedEmails))->toBe([$matchedUser->email]);
})->with([
    'percent without an owner' => ['%@example.com', false],
    'underscore with an owner' => ['a_@example.com', true],
    'literal escape character' => ['a!%@example.com', true],
    'standalone escape character' => ['a!b@example.com', true],
    'quoted local part with backslash' => ['"quoted\\local"@example.com', true],
]);

it('never auto-links or provisions from an unverified email', function (array $configOverrides, mixed $emailVerified): void {
    localUser('sso.user@example.com');

    assertRefused(ssoLogin($this, fakeProvider($configOverrides), ['email_verified' => $emailVerified]), LoginRefusalReasonEnum::EmailNotVerified);
})->with([
    'auto-link, false' => [['auto_link' => true], false],
    'auto-link, missing (Entra)' => [['auto_link' => true], null],
    'auto-link, string false' => [['auto_link' => true], 'false'],
    'JIT, false' => [['provision_users' => true], false],
]);

it('accepts the string "true" as a verified email', function (): void {
    localUser('sso.user@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['email_verified' => 'true'])->assertRedirect('/');
});

it('links without email_verified when require_verified_email is off (Entra ID)', function (): void {
    $user = localUser('sso.user@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true, 'require_verified_email' => false]), ['email_verified' => null])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id);
});

it('refuses a login without a usable email when linking is needed', function (mixed $email, LoginRefusalReasonEnum $reason): void {
    assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true, 'provision_users' => true]), ['email' => $email]), $reason);
})->with([
    'not released' => [null, LoginRefusalReasonEnum::EmailNotReleased],
    'empty' => ['', LoginRefusalReasonEnum::EmailNotReleased],
    'blank' => ['   ', LoginRefusalReasonEnum::EmailNotReleased],
    'not an email' => ['not-an-email', LoginRefusalReasonEnum::EmailMissing],
    'no domain' => ['anna@', LoginRefusalReasonEnum::EmailMissing],
    'domain that cannot be converted' => ['anna@müller..example', LoginRefusalReasonEnum::EmailMissing],
]);

it('does not auto-link a user already linked to another identity of the same issuer', function (): void {
    $user = localUser('sso.user@example.com');
    linkIdentity($user, 'the-original-subject');

    assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true]), ['sub' => 'an-attacker-subject']), LoginRefusalReasonEnum::LinkedToAnotherIdentity);
});

it('refuses an auto-link that loses the race to a concurrent link of the same user', function (): void {
    $user = localUser('sso.user@example.com');

    // A concurrent callback with another subject links the user right after
    // this login checked for an existing link, before it inserts its own row.
    $hasConcurrentLink = false;
    DB::listen(function (QueryExecuted $query) use ($user, &$hasConcurrentLink): void {
        if ($hasConcurrentLink || ! str_starts_with($query->sql, 'select exists') || ! str_contains($query->sql, 'user_identities')) {
            return;
        }

        $hasConcurrentLink = true;
        DB::table('user_identities')->insert([
            'public_id' => (string) Str::uuid7(),
            'user_id' => $user->id,
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'the-concurrent-subject',
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    });

    assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true]), ['sub' => 'an-attacker-subject']), LoginRefusalReasonEnum::LinkedToAnotherIdentity);

    expect(UserIdentity::query()->sole()->subject)->toBe('the-concurrent-subject');
    Event::assertNotDispatched(OidcIdentityLinkedEvent::class);
});

/**
 * Runs $concurrentLogin once, right after this login looked its (issuer, sub)
 * up and found nothing: the window in which a concurrent login of the same
 * IdP account can finish first.
 */
function afterIdentityLookup(Closure $concurrentLogin): void
{
    $hasRun = false;
    DB::listen(function (QueryExecuted $query) use ($concurrentLogin, &$hasRun): void {
        if ($hasRun || ! str_starts_with($query->sql, 'select *') || ! str_contains($query->sql, 'user_identities') || ! str_contains($query->sql, 'subject')) {
            return;
        }

        $hasRun = true;
        $concurrentLogin();
    });
}

it('signs in the loser of two concurrent first logins of the same sub as the linked user', function (array $configOverrides, bool $hasLocalUser): void {
    $user = $hasLocalUser ? localUser('sso.user@example.com') : null;

    afterIdentityLookup(function () use (&$user): void {
        $user ??= localUser('sso.user@example.com');
        DB::table('user_identities')->insert([
            'public_id' => (string) Str::uuid7(),
            'user_id' => $user->id,
            'issuer' => 'https://idp.example.com/realms/test',
            'subject' => 'fake-subject-1',
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    });

    ssoLogin($this, fakeProvider($configOverrides))->assertRedirect('/');

    expect(auth()->id())->toBe($user->id)
        ->and(UserIdentity::query()->sole()->user_id)->toBe($user->id);
    Event::assertNotDispatched(OidcIdentityLinkedEvent::class);
    Event::assertNotDispatched(OidcUserProvisionedEvent::class);
})->with([
    'auto-link' => [['auto_link' => true], true],
    'JIT' => [['provision_users' => true], false],
    'JIT and auto-link' => [['provision_users' => true, 'auto_link' => true], false],
]);

it('still refuses an inactive user who won the race', function (): void {
    $user = localUser('sso.user@example.com', ['is_active' => false]);

    afterIdentityLookup(fn () => DB::table('user_identities')->insert([
        'public_id' => (string) Str::uuid7(),
        'user_id' => $user->id,
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'fake-subject-1',
        'created_at' => now(),
        'updated_at' => now(),
    ]));

    assertRefused(ssoLogin($this, fakeProvider(['auto_link' => true, 'users.active_column' => 'is_active'])), LoginRefusalReasonEnum::InactiveUser);
});

it('auto-links a user linked only at another issuer', function (): void {
    $user = localUser('sso.user@example.com');
    linkIdentity($user, 'fake-subject-1', 'https://old-idp.example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]))->assertRedirect('/');

    expect(auth()->id())->toBe($user->id)->and(UserIdentity::query()->count())->toBe(2);
});

it('never duplicates an existing account through JIT when auto-link is off', function (): void {
    localUser('sso.user@example.com');

    assertRefused(ssoLogin($this, fakeProvider(['provision_users' => true])), LoginRefusalReasonEnum::AccountNotLinked);
    expect(User::query()->count())->toBe(1);
});

it('returns the usual refusal when another account takes the provisioned email', function (bool $isDeleted): void {
    config()->set('auth.providers.users.model', SoftDeletingUser::class);
    $provider = fakeProvider(['provision_users' => true]);
    $email = 'sso.user@example.com';
    $hasInsertedUser = false;

    DB::listen(function (QueryExecuted $query) use ($email, $isDeleted, &$hasInsertedUser): void {
        if ($hasInsertedUser || ! str_contains($query->sql, 'escape') || ! in_array($email, $query->bindings, true)) {
            return;
        }

        $hasInsertedUser = true;
        localUser($email, ['deleted_at' => $isDeleted ? now() : null]);
    });

    assertRefused(ssoLogin($this, $provider), $isDeleted ? LoginRefusalReasonEnum::DeletedUser : LoginRefusalReasonEnum::AccountNotLinked);
    expect(User::query()->count())->toBe(1)
        ->and(UserIdentity::query()->count())->toBe(0);
})->with([false, true]);

it('preserves a provisioning constraint error unrelated to the requested email', function (): void {
    localUser('existing@example.com');
    $provider = fakeProvider(['provision_users' => true]);
    $provisioner = Mockery::mock(UserProvisioningContract::class);
    $provisioner->shouldReceive('provision')->once()->andReturnUsing(fn (): User => localUser('existing@example.com'));
    app()->instance(UserProvisioningContract::class, $provisioner);
    $identity = completeLogin($provider, ['email' => 'new@example.com']);

    expect(fn () => app(UserLinkingService::class)->resolve($identity))->toThrow(UniqueConstraintViolationException::class)
        ->and(UserIdentity::query()->count())->toBe(0);
});

it('provisions a new user just in time and reuses it on the next login', function (): void {
    $identityProvider = fakeProvider(['provision_users' => true]);

    ssoLogin($this, $identityProvider, ['email' => 'New.User@Example.com', 'name' => 'New User'])->assertRedirect('/');

    $user = User::query()->sole();
    expect($user->only(['name', 'email']))->toBe(['name' => 'New User', 'email' => 'new.user@example.com'])
        ->and($user->email_verified_at)->not->toBeNull()
        ->and(auth()->id())->toBe($user->id);
    Event::assertDispatched(OidcUserProvisionedEvent::class, fn (OidcUserProvisionedEvent $event): bool => queuedOidcEventProperties($event) === ['identityPublicId' => UserIdentity::query()->sole()->public_id]);

    auth()->logout();
    ssoLogin($this, $identityProvider, ['email' => 'new.user@example.com'])->assertRedirect('/');

    expect(User::query()->count())->toBe(1)->and(UserIdentity::query()->count())->toBe(1);
});

it('keeps an explicitly unverified address unverified on a provisioned account', function (mixed $isEmailVerified): void {
    ssoLogin($this, fakeProvider(['provision_users' => true, 'require_verified_email' => false]), ['email_verified' => $isEmailVerified])
        ->assertRedirect('/');

    expect(User::query()->sole()->email_verified_at)->toBeNull();
})->with([false, 'false']);

it('provisions the name from given_name and family_name when the IdP sends no name', function (): void {
    ssoLogin($this, fakeProvider(['provision_users' => true]), ['name' => null, 'given_name' => 'Grace', 'family_name' => 'Hopper'])->assertRedirect('/');

    expect(User::query()->sole()->name)->toBe('Grace Hopper');
});

it('exposes the person name of the identity for first_name / last_name apps', function (): void {
    app()->bind(UserProvisioningContract::class, fn () => new class implements UserProvisioningContract
    {
        public function provision(AuthenticatedIdentityData $identity, string $email): User
        {
            $personName = $identity->personName();

            return localUser($email, ['name' => $personName?->familyName.', '.$personName?->givenName]);
        }
    });

    ssoLogin($this, fakeProvider(['provision_users' => true]), ['given_name' => 'Ada', 'family_name' => 'Lovelace'])->assertRedirect('/');

    expect(User::query()->sole()->name)->toBe('Lovelace, Ada');
});

it('provisions only allowed email domains', function (): void {
    $identityProvider = fakeProvider(['provision_users' => true, 'allowed_domains' => ['Example.com']]);

    assertRefused(ssoLogin($this, $identityProvider, ['email' => 'mallory@evil.example']), LoginRefusalReasonEnum::DomainNotAllowed);

    ssoLogin($this, $identityProvider, ['sub' => 'other', 'email' => 'ok@example.com'])->assertRedirect('/');
    expect(User::query()->count())->toBe(1);
});

it('does not treat LIKE wildcards in an email as a match', function (): void {
    $victim = localUser('axb@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true, 'provision_users' => true]), ['email' => 'a_b@example.com'])->assertRedirect('/');

    expect(auth()->id())->not->toBe($victim->id)
        ->and(UserIdentity::query()->where('user_id', $victim->id)->exists())->toBeFalse();
});

it('uses the app provisioning when bound', function (): void {
    app()->bind(UserProvisioningContract::class, fn () => new class implements UserProvisioningContract
    {
        public function provision(AuthenticatedIdentityData $identity, string $email): User
        {
            return localUser($email, ['name' => 'Provisioned by the app']);
        }
    });

    ssoLogin($this, fakeProvider(['provision_users' => true]))->assertRedirect('/');

    expect(User::query()->sole()->name)->toBe('Provisioned by the app');
});

it('refuses inactive users', function (array $configOverrides, Closure $prepareUser): void {
    $prepareUser();

    assertRefused(ssoLogin($this, fakeProvider(['users.active_column' => 'is_active', ...$configOverrides])), LoginRefusalReasonEnum::InactiveUser);
})->with([
    'linked' => [[], fn () => linkIdentity(localUser(attributes: ['is_active' => false]))],
    'auto-linked' => [['auto_link' => true], fn () => localUser('sso.user@example.com', ['is_active' => false])],
    'provisioned inactive by the app' => [['provision_users' => true], fn () => app()->bind(UserProvisioningContract::class, fn () => new class implements UserProvisioningContract
    {
        public function provision(AuthenticatedIdentityData $identity, string $email): User
        {
            return localUser($email, ['is_active' => false]);
        }
    })],
]);

it('sends protocol failures back to the login page with a generic message', function (): void {
    fakeProvider();
    $this->get('/auth/oidc/redirect');

    $this->get('/auth/oidc/callback?code=stolen&state=forged')
        ->assertRedirect('/login')
        ->assertSessionHasErrors(['email' => 'SSO login failed. Try again or use email and password.']);
});

it('answers 404 on both routes while SSO is off', function (): void {
    $this->get('/auth/oidc/redirect')->assertNotFound();
    $this->get('/auth/oidc/callback')->assertNotFound();
});

it('keeps signed-in users away from the SSO routes', function (): void {
    fakeProvider();

    $this->actingAs(localUser())->get('/auth/oidc/redirect')->assertRedirect();
    expect(session()->has('oidc.pending_logins'))->toBeFalse();
});

it('cycles the remember token of the linked user on a back-channel logout', function (): void {
    $identityProvider = fakeProvider();
    $user = localUser(attributes: ['remember_token' => 'old-remember-token']);
    linkIdentity($user);

    $this->post('/auth/oidc/backchannel-logout', [
        'logout_token' => $identityProvider->sign($identityProvider->logoutTokenClaims(['sid' => null]), ['typ' => 'logout+jwt']),
    ])->assertOk();

    expect($user->refresh()->remember_token)->not->toBe('old-remember-token')->toHaveLength(60);
});

it('ends an OIDC session when the back-channel remember token update fails', function (): void {
    $provider = fakeProvider();
    $user = localUser(attributes: ['remember_token' => 'old-remember-token']);
    linkIdentity($user);
    Route::middleware('web')->get('/logout-probe', fn () => auth()->check() ? 'signed-in' : 'guest');
    ssoLogin($this, $provider)->assertRedirect('/');
    $this->get('/logout-probe')->assertOk()->assertSeeText('signed-in');

    Event::fake([OidcLogoutReceivedEvent::class]);
    Log::spy();
    $shouldFailSave = true;
    User::saving(function (User $savingUser) use (&$shouldFailSave): void {
        if ($shouldFailSave && $savingUser->isDirty('remember_token')) {
            throw new RuntimeException('Remember token persistence unavailable');
        }
    });
    $token = $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt']);
    $response = $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $token]);

    // Let the session guard clean up the browser after the failed server-side write.
    $shouldFailSave = false;
    $response->assertOk();
    expect(OidcLogoutRevocation::query()->count())->toBe(1)
        ->and($user->refresh()->remember_token)->toBe('old-remember-token');
    Event::assertDispatched(OidcLogoutReceivedEvent::class);
    Log::shouldHaveReceived('warning')->with('OIDC logout remember token rotation failed.', [
        'exception' => RuntimeException::class,
    ])->once();

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $token])->assertBadRequest();
    Cache::flush();
    $this->get('/logout-probe')->assertOk()->assertSeeText('guest');
});

it('logs in through the routes and logs out at the IdP afterwards', function (): void {
    $identityProvider = fakeProvider();
    linkIdentity(localUser());
    ssoLogin($this, $identityProvider);

    $endSessionUrl = app(RpInitiatedLogoutService::class)->endSessionUrl(session()->driver());

    expect($endSessionUrl)->toStartWith($identityProvider->issuer.'/protocol/openid-connect/logout?id_token_hint=');
});

it('provisions a verified address with an internationalised domain in its ASCII form', function (array $allowedDomains): void {
    ssoLogin($this, fakeProvider(['provision_users' => true, 'allowed_domains' => $allowedDomains]), ['email' => 'Anna@MÜLLER.example'])
        ->assertRedirect('/');

    expect(User::query()->sole()->email)->toBe('anna@xn--mller-kva.example');
})->with([
    'every domain' => [[]],
    'allowed in Unicode' => [['Müller.example']],
    'allowed in ASCII' => [['xn--mller-kva.example']],
]);

it('links a local account in either spelling of an internationalised domain, never an unaccented one', function (string $localEmail, string $claimedEmail): void {
    localUser('anna@muller.example');
    $user = localUser($localEmail);

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => $claimedEmail])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id);
})->with([
    'local ASCII, claim Unicode' => ['anna@xn--mller-kva.example', 'anna@müller.example'],
    'local ASCII, claim ASCII' => ['anna@xn--mller-kva.example', 'anna@xn--mller-kva.example'],
]);

it('links a local account stored with the Unicode domain', function (string $claimedEmail): void {
    $user = localUser('anna@müller.example');

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['email' => $claimedEmail])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id);
})->with(['anna@müller.example', 'anna@xn--mller-kva.example']);

it('does not map one domain to another', function (): void {
    $user = localUser('anna@strasse.example');
    localUser('bob@example.com');
    $identityProvider = fakeProvider(['auto_link' => true, 'provision_users' => true]);

    ssoLogin($this, $identityProvider, ['email' => 'anna@straße.example'])->assertRedirect('/');
    expect(auth()->id())->not->toBe($user->id);
    auth()->logout();

    // Full-width letters map to example.com, whose mailbox belongs to someone else.
    assertRefused(ssoLogin($this, $identityProvider, ['sub' => 'other', 'email' => 'bob@ｅｘａｍｐｌｅ.com']), LoginRefusalReasonEnum::EmailMissing);
});

it('keeps personal data out of the log when the database fails during the callback', function (string $failingQuery): void {
    $identityProvider = fakeProvider(['provision_users' => true]);

    // An unknown column or function makes the real query fail, with its bindings in the message.
    match ($failingQuery) {
        'users insert' => User::creating(fn (User $user) => $user->setAttribute('no_such_column', 'x')),
        'user_identities read' => UserIdentity::addGlobalScope('broken', fn (Builder $query) => $query->whereRaw('no_such_function() = 1')),
    };
    $logged = [];
    Event::listen(MessageLogged::class, function (MessageLogged $event) use (&$logged): void {
        $logged[] = $event->message.' '.json_encode($event->context);
    });

    ssoLogin($this, $identityProvider, ['sub' => 'leaky-subject', 'email' => 'sso.user@example.com', 'email_verified' => true, 'name' => 'Sso User'])
        ->assertRedirect('/login')
        ->assertSessionHasErrors(['email' => 'SSO login failed. Try again or use email and password.']);

    $this->assertGuest();
    expect($logged)->toHaveCount(1)
        ->and($logged[0])->toStartWith('OIDC login could not be stored.')
        ->and($logged[0])->toContain(addslashes(QueryException::class))
        ->and($logged[0])->toContain('"code":')
        ->and(implode("\n", $logged))->not->toContain('sso.user@example.com')
        ->not->toContain('Sso User')
        ->not->toContain('leaky-subject')
        ->not->toContain('idp.example.com')
        ->not->toContain('$2y$');
})->with(['users insert', 'user_identities read']);

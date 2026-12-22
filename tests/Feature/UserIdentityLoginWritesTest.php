<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Oidc\Contracts\UserClaimSynchronizationContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Export\OidcExporter;
use Qiick\Oidc\Models\UserIdentity;

/*
 * M2: every login writes last_* auth metadata from the validated id_token.
 * S9: UserClaimSynchronizationContract runs after role mapping (no-op by default).
 */

it('writes last login auth metadata from the validated id_token on every login', function (): void {
    Date::setTestNow('2026-11-22 12:00:00');
    $user = localUser();
    linkIdentity($user, 'user-42');
    $authenticationTime = Date::now()->subMinute()->getTimestamp();

    ssoLogin($this, fakeProvider(), [
        'sub' => 'user-42',
        'auth_time' => $authenticationTime,
        'acr' => 'urn:mace:incommon:iap:silver',
        'amr' => ['pwd', 'mfa'],
    ])->assertRedirect('/');

    $identity = UserIdentity::query()->sole();

    expect($identity->last_login_at?->equalTo(Date::now()))->toBeTrue()
        ->and($identity->last_auth_time_at?->getTimestamp())->toBe($authenticationTime)
        ->and($identity->last_acr)->toBe('urn:mace:incommon:iap:silver')
        ->and($identity->last_amr)->toBe(['pwd', 'mfa'])
        ->and($identity->last_id_token_alg)->toBe('RS256');
});

it('stores authentication time only inside the inclusive portable database range', function (?int $authenticationTime, ?string $storedTime): void {
    linkIdentity(localUser())->forceFill(['last_auth_time_at' => Date::now()])->save();
    ssoLogin($this, fakeProvider(), ['auth_time' => $authenticationTime])->assertRedirect('/');

    expect(UserIdentity::query()->sole()->getRawOriginal('last_auth_time_at'))->toBe($storedTime);
})->with([
    'absent' => [null, null],
    'below the earliest' => [-30_610_224_001, null],
    'earliest supported' => [-30_610_224_000, '1000-01-01 00:00:00'],
    'latest supported' => [253_402_300_799, '9999-12-31 23:59:59'],
    'above the latest' => [253_402_300_800, null],
    'milliseconds' => [1_797_948_264_000, null],
]);

it('stores and exports identity timestamps in UTC in a non-UTC app', function (): void {
    $previousTimezone = date_default_timezone_get();
    Config::set('app.timezone', 'Europe/Rome');
    date_default_timezone_set('Europe/Rome');

    try {
        Date::setTestNow(Date::parse('2026-12-06T14:00:00Z'));
        $user = localUser();
        linkIdentity($user);

        Date::setTestNow(Date::parse('2026-12-06T15:00:00Z'));
        ssoLogin($this, fakeProvider(), ['auth_time' => Date::now()->getTimestamp()])->assertRedirect('/');

        $identity = UserIdentity::query()->sole();
        expect($identity->getRawOriginal('created_at'))->toBe('2026-12-06 14:00:00')
            ->and($identity->getRawOriginal('updated_at'))->toBe('2026-12-06 15:00:00')
            ->and($identity->getRawOriginal('last_login_at'))->toBe('2026-12-06 15:00:00')
            ->and($identity->getRawOriginal('last_auth_time_at'))->toBe('2026-12-06 15:00:00');

        $export = app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid());
        $exportedIdentity = $export['user_identities']['rows'][0];

        expect($exportedIdentity['last_login_at'])->toBe('2026-12-06T15:00:00Z')
            ->and($exportedIdentity['last_auth_time_at'])->toBe('2026-12-06T15:00:00Z');
    } finally {
        date_default_timezone_set($previousTimezone);
    }
});

it('snapshots link-time profile claims and link_method on auto-link', function (): void {
    $user = localUser('ada@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]), [
        'sub' => 'user-42',
        'email' => 'ada@example.com',
        'email_verified' => true,
        'preferred_username' => 'ada',
        'name' => 'Ada Lovelace',
    ])->assertRedirect('/');

    expect(UserIdentity::query()->sole()->only([
        'link_method',
        'email_at_link',
        'email_verified_at_link',
        'preferred_username_at_link',
        'name_at_link',
    ]))->toBe([
        'link_method' => 'auto_link_email',
        'email_at_link' => 'ada@example.com',
        'email_verified_at_link' => true,
        'preferred_username_at_link' => 'ada',
        'name_at_link' => 'Ada Lovelace',
    ]);
});

it('sets link_method to jit when provisioning a new user', function (): void {
    ssoLogin($this, fakeProvider(['provision_users' => true]), [
        'sub' => 'new-user',
        'email' => 'new@example.com',
        'email_verified' => true,
    ])->assertRedirect('/');

    expect(UserIdentity::query()->sole()->link_method)->toBe('jit');
});

it('preserves long display claims for a JIT identity and fits the host user name', function (): void {
    $displayName = str_repeat('é', 300);
    $preferredUsername = str_repeat('界', 300);

    ssoLogin($this, fakeProvider(['provision_users' => true]), [
        'name' => str_repeat('é', 150)."\0".str_repeat('é', 150),
        'preferred_username' => $preferredUsername,
    ])->assertRedirect('/');

    $identity = UserIdentity::query()->sole();

    expect($identity->name_at_link)->toBe($displayName)
        ->and($identity->preferred_username_at_link)->toBe($preferredUsername)
        ->and($identity->user?->getAttribute('name'))->toBe(str_repeat('é', 255));
});

it('bounds multibyte display snapshots when linking an existing user', function (): void {
    $user = localUser('ada@example.com');
    $displayName = str_repeat('é', 1024);
    $preferredUsername = str_repeat('界', 1024);

    ssoLogin($this, fakeProvider(['auto_link' => true]), [
        'email' => $user->email,
        'name' => $displayName.' extra',
        'preferred_username' => str_repeat('界', 512)."\0".str_repeat('界', 512).'-extra',
    ])->assertRedirect('/');

    $identity = UserIdentity::query()->sole();

    expect($identity->name_at_link)->toBe($displayName)
        ->and($identity->preferred_username_at_link)->toBe($preferredUsername);
});

it('calls the claim synchronisation contract once for a successful login', function (bool $shouldProvisionUser): void {
    if (! $shouldProvisionUser) {
        linkIdentity(localUser(), 'user-42');
    }

    $synchronizedUserIds = new class
    {
        /** @var list<int> */
        public array $ids = [];
    };

    app()->instance(UserClaimSynchronizationContract::class, new class($synchronizedUserIds) implements UserClaimSynchronizationContract
    {
        public function __construct(private object $synchronizedUserIds) {}

        public function synchronize(Model&Authenticatable $user, AuthenticatedIdentityData $identity): void
        {
            $this->synchronizedUserIds->ids[] = (int) $user->getAuthIdentifier();
        }
    });

    ssoLogin($this, fakeProvider(['provision_users' => $shouldProvisionUser]), ['sub' => 'user-42'])->assertRedirect('/');

    expect($synchronizedUserIds->ids)->toBe([(int) UserIdentity::query()->sole()->user_id]);
})->with([false, true]);

it('leaves local user columns untouched under the default no-op claim synchroniser', function (): void {
    $user = localUser('ada@example.com', ['name' => 'Admin Edited Name']);
    linkIdentity($user, 'user-42');

    ssoLogin($this, fakeProvider(), [
        'sub' => 'user-42',
        'name' => 'IdP Profile Name',
        'email' => 'idp-profile@example.com',
    ])->assertRedirect('/');

    expect($user->fresh()->only(['name', 'email']))->toBe([
        'name' => 'Admin Edited Name',
        'email' => 'ada@example.com',
    ]);
});

it('marks legacy imports with link_method legacy_import', function (): void {
    Schema::table('users', fn (Blueprint $table) => $table->string('oidc_sub')->nullable()->unique());
    $user = localUser('ada@example.com', ['oidc_sub' => 'sub-ada']);

    $this->artisan('oidc:import-legacy-subjects', ['--issuer' => 'https://idp.example.com/realms/externa'])->assertSuccessful();

    expect(UserIdentity::query()->where('user_id', $user->id)->sole()->link_method)->toBe('legacy_import');
});

it('snapshots email_verified as sent, including the string forms', function (mixed $emailVerified, ?bool $snapshot): void {
    localUser('ada@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true, 'require_verified_email' => false]), [
        'sub' => 'user-42',
        'email' => 'ada@example.com',
        'email_verified' => $emailVerified,
    ])->assertRedirect('/');

    expect(UserIdentity::query()->sole()->email_verified_at_link)->toBe($snapshot);
})->with([
    'true' => [true, true],
    'string true' => ['true', true],
    'false' => [false, false],
    'string false' => ['false', false],
    'absent' => [null, null],
    'anything else' => ['yes', null],
]);

it('snapshots no empty or non-string profile handle', function (mixed $profileValue): void {
    localUser('ada@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]), [
        'sub' => 'user-42',
        'email' => 'ada@example.com',
        'preferred_username' => $profileValue,
        'name' => $profileValue,
    ])->assertRedirect('/');

    expect(UserIdentity::query()->sole()->only(['preferred_username_at_link', 'name_at_link']))
        ->toBe(['preferred_username_at_link' => null, 'name_at_link' => null]);
})->with(['empty' => '', 'not a string' => 42]);

it('trims the email claim before validating, matching and storing it', function (): void {
    $user = localUser('ada@example.com');

    ssoLogin($this, fakeProvider(['auto_link' => true]), ['sub' => 'user-42', 'email' => '  Ada@Example.com '])->assertRedirect('/');

    expect(auth()->id())->toBe($user->id)
        ->and(UserIdentity::query()->sole()->email_at_link)->toBe('ada@example.com');
});

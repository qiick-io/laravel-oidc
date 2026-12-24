<?php

declare(strict_types=1);

use Carbon\CarbonInterval;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Tests\Support\User;

it('retries a remember token deadlock without reinserting the logout revocation', function (): void {
    $provider = fakeProvider();
    $user = localUser(attributes: ['remember_token' => 'old-remember-token']);
    linkIdentity($user);

    $revocationInserts = 0;
    OidcLogoutRevocation::creating(function () use (&$revocationInserts): void {
        $revocationInserts++;
    });

    $rotationAttempts = 0;
    User::saving(function (User $savingUser) use (&$rotationAttempts): void {
        if ($savingUser->isDirty('remember_token') && ++$rotationAttempts === 1) {
            throw new QueryException(
                $savingUser->getConnection()->getName(),
                'update users set remember_token = ?',
                [],
                new PDOException('Deadlock found when trying to get lock; try restarting transaction', 40001),
            );
        }
    });

    Log::spy();
    $logoutToken = $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt']);
    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();

    expect($rotationAttempts)->toBe(2)
        ->and($revocationInserts)->toBe(1)
        ->and(OidcLogoutRevocation::query()->count())->toBe(1)
        ->and($user->refresh()->remember_token)->not->toBe('old-remember-token');
    Log::shouldNotHaveReceived('warning');
});

/** Fails the first inserts into the ledger the way SQLite does while another connection writes. */
function lockLedgerFor(int $failingInserts): void
{
    OidcLogoutRevocation::creating(function () use (&$failingInserts): void {
        if ($failingInserts-- > 0) {
            throw new QueryException('testing', 'insert into oidc_logout_revocations (sub) values (?)', ['secret-subject'], new PDOException('SQLSTATE[HY000]: General error: 5 database is locked'));
        }
    });
}

it('waits and tries again while another connection locks the logout ledger', function (): void {
    $provider = fakeProvider();
    Sleep::fake();
    $waits = [];
    Sleep::whenFakingSleep(function (CarbonInterval $duration) use (&$waits): void {
        $waits[] = $duration->totalMilliseconds;
    });
    lockLedgerFor(5);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt'])])->assertOk();

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
    // Each wait is a random time in a range that doubles.
    expect($waits)->toHaveCount(5);

    foreach ([50, 100, 200, 400, 800] as $index => $shortestMilliseconds) {
        expect($waits[$index])->toBeGreaterThanOrEqual($shortestMilliseconds)->toBeLessThanOrEqual(2 * $shortestMilliseconds);
    }
});

it('answers 400 for a logout it could not store and accepts the same token later', function (): void {
    $provider = fakeProvider();
    Sleep::fake();
    Log::spy();
    lockLedgerFor(6);
    $logoutToken = $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt']);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertStatus(400)
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertExactJson(['error' => 'invalid_request', 'error_description' => 'The logout could not be stored.']);
    Log::shouldHaveReceived('error')->once()->withArgs(fn (string $message, array $context): bool => $message === 'OIDC back-channel logout could not be stored.'
        && $context === ['exception' => QueryException::class, 'code' => 0]);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();
    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

it('leaves the retry to an app that stores the logout in its own transaction', function (): void {
    fakeProvider();
    Sleep::fake();
    lockLedgerFor(1);
    $logoutToken = new LogoutTokenData('https://idp.example.com/realms/test', 'user-42', 'sid-1', 'jti-1');

    expect(fn () => DB::transaction(fn () => app(SessionRevocationService::class)->revoke($logoutToken)))->toThrow(DeadlockException::class);
    Sleep::assertNeverSlept();
});

it('does not wait for a database error that is not a lock', function (): void {
    $provider = fakeProvider();
    Sleep::fake();
    OidcLogoutRevocation::creating(fn () => throw new QueryException('testing', 'insert', [], new PDOException('no such table')));

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt'])])->assertStatus(400);
    Sleep::assertNeverSlept();
});

it('leaves a user without a remember token alone', function (): void {
    $provider = fakeProvider();
    $user = localUser();
    linkIdentity($user);
    Log::spy();

    foreach ([[], ['sub' => 'nobody-here']] as $claims) {
        $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $provider->sign($provider->logoutTokenClaims($claims), ['typ' => 'logout+jwt'])])->assertOk();
    }

    expect($user->refresh()->remember_token)->toBeNull();
    Log::shouldNotHaveReceived('warning');
});

it('leaves a user model that switched remember tokens off alone', function (): void {
    // The usual way to switch them off: the getter answers null instead of a string.
    $userModel = new class extends User
    {
        protected $table = 'users';

        public function getRememberToken(): ?string
        {
            return null;
        }
    };
    $provider = fakeProvider(['users.model' => $userModel::class]);
    $user = localUser();
    linkIdentity($user);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt'])])->assertOk();

    expect($user->refresh()->remember_token)->toBeNull();
});

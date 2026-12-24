<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use Qiick\Oidc\Models\OidcLogoutRevocation;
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
    lockLedgerFor(5);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt'])])->assertOk();

    expect(OidcLogoutRevocation::query()->count())->toBe(1);
    Sleep::assertSleptTimes(5);
});

it('answers 503 for a logout it could not store and accepts the same token later', function (): void {
    $provider = fakeProvider();
    Sleep::fake();
    Log::spy();
    lockLedgerFor(6);
    $logoutToken = $provider->sign($provider->logoutTokenClaims(), ['typ' => 'logout+jwt']);

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])
        ->assertStatus(503)
        ->assertHeader('Retry-After', '5')
        ->assertExactJson(['error' => 'temporarily_unavailable']);
    Log::shouldHaveReceived('error')->once()->withArgs(fn (string $message, array $context): bool => ! str_contains($message.json_encode($context), 'secret-subject'));

    $this->post('/auth/oidc/backchannel-logout', ['logout_token' => $logoutToken])->assertOk();
    expect(OidcLogoutRevocation::query()->count())->toBe(1);
});

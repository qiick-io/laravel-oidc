<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Log;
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

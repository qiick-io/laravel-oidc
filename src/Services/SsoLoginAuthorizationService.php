<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Request-local proof that the next Login event of a user on a guard is part
 * of an SSO login, so SSO-only mode lets it through.
 *
 * Session state cannot be that proof: a parked SSO identity stays in the
 * session while the app's second factor is pending, and any other login of
 * the same user in that session would otherwise pass as the SSO login. The
 * proof lives only for the current request (a scoped binding) and is used up
 * by the login it authorizes.
 *
 * - The package records the callback's own Auth::login().
 * - Fortify's two-factor challenge is recorded through its
 *   `ValidTwoFactorAuthenticationCodeProvided` event.
 * - An app with its own SecondFactorChallengeContract calls
 *   recordSecondFactor() right before the Auth::login() that ends its
 *   challenge.
 *
 * Also reports the result of pending identity promotion within the request
 * so a completed challenge can be distinguished from an older SSO session.
 */
final class SsoLoginAuthorizationService
{
    /** @var array<string, array<int|string, int|string>> user ids by guard, indexed by themselves */
    private array $callbackLogins = [];

    /** @var array<string, array<int|string, int|string>> user ids by guard, indexed by themselves */
    private array $passedSecondFactors = [];

    /** @var array<string, int|string> user ids by guard for the most recent login on each guard */
    private array $promotedUserIdsByGuard = [];

    /**
     * @internal Called by the package's callback right before its Auth::login().
     */
    public function recordCallbackLogin(string $guard, Authenticatable $user): void
    {
        $userId = $this->userId($user);
        $this->callbackLogins[$guard][$userId] = $userId;
    }

    /**
     * Records that this user passed the app's second factor on this request,
     * right before the Auth::login() that ends the challenge.
     */
    public function recordSecondFactor(string $guard, Authenticatable $user): void
    {
        $userId = $this->userId($user);
        $this->passedSecondFactors[$guard][$userId] = $userId;
    }

    /**
     * Whether the latest login on this guard promoted a readable pending SSO
     * identity for this user in the current request. Read after Auth::login().
     */
    public function hasPromotedPendingSsoIdentity(string $guard, Authenticatable $user): bool
    {
        return ($this->promotedUserIdsByGuard[$guard] ?? null) === $this->userId($user);
    }

    /** @internal Called after a readable parked identity has been stored. */
    public function recordPendingSsoIdentityPromotion(string $guard, Authenticatable $user): void
    {
        $this->promotedUserIdsByGuard[$guard] = $this->userId($user);
    }

    /** @internal Called before a login so it cannot inherit a previous result. */
    public function forgetPendingSsoIdentityPromotion(string $guard): void
    {
        unset($this->promotedUserIdsByGuard[$guard]);
    }

    /**
     * @internal Whether this login is the callback's own login; uses the proof up.
     */
    public function pullCallbackLogin(string $guard, Authenticatable $user): bool
    {
        return $this->pull($this->callbackLogins, $guard, $this->userId($user));
    }

    /**
     * @internal Whether this user passed the second factor on this request; uses the proof up.
     */
    public function pullSecondFactor(string $guard, Authenticatable $user): bool
    {
        return $this->pull($this->passedSecondFactors, $guard, $this->userId($user));
    }

    /**
     * @param  array<string, array<int|string, int|string>>  $proofs
     */
    private function pull(array &$proofs, string $guard, int|string $userId): bool
    {
        $hasProof = isset($proofs[$guard][$userId]);
        unset($proofs[$guard][$userId]);

        return $hasProof;
    }

    private function userId(Authenticatable $user): int|string
    {
        /** @var int|string $userId Laravel's guards store the identifier in the session, so it is a scalar. */
        $userId = $user->getAuthIdentifier();

        return $userId;
    }
}

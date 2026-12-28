<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Session\Session;
use Illuminate\Support\Facades\Date;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\IdentitySessionData;

/**
 * Keeps the SSO identity of the current login in the Laravel session.
 *
 * Call remember() right after Auth::login() and the session regeneration, so
 * the identity lives in the new session id. Laravel copies session data on
 * regenerate() and drops it on invalidate(), which is the lifecycle wanted.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class IdentitySessionService
{
    public const string SESSION_KEY = 'oidc.identity';

    public const string PENDING_SESSION_KEY = 'oidc.pending_identity';

    public function remember(Session $session, AuthenticatedIdentityData $identity): void
    {
        $session->put(self::SESSION_KEY, $this->identitySession($identity)->toArray());
    }

    /**
     * Parks the identity while the app runs its own second factor. The
     * PromotePendingIdentityListener moves it to the session identity when
     * that user signs in on that guard, so logout and back-channel logout
     * work after the challenge too.
     *
     * @param  int|string  $userId  the user's auth identifier
     * @param  string  $guard  the guard the challenge will sign the user in on
     */
    public function rememberPending(Session $session, AuthenticatedIdentityData $identity, int|string $userId, string $guard): void
    {
        $session->put(self::PENDING_SESSION_KEY, [
            'user_id' => $userId,
            'guard' => $guard,
            // The app's second factor gets ten minutes.
            'expires_at' => Date::now()->addMinutes(10)->getTimestamp(),
            'identity' => $this->identitySession($identity)->toArray(),
        ]);
    }

    /**
     * Reports whether an SSO identity is still parked in the app's session.
     * Only the challenge completion path checks whether it can be promoted.
     */
    public function hasPending(Session $session): bool
    {
        return $session->has(self::PENDING_SESSION_KEY);
    }

    /**
     * Includes unreadable identities so an expired SSO challenge cannot be
     * mistaken for a local sign-in after promotion.
     */
    public function hasStoredOrPendingIdentity(Session $session): bool
    {
        return $session->has(self::SESSION_KEY) || $this->hasPending($session);
    }

    /**
     * Takes the identity parked for this user and guard out of the session
     * without storing it, so a login can be decided before anything is
     * written. Any other login just drops it. A parked identity alone does
     * not authorize a login in SSO-only mode: that also needs request-local
     * proof of the second factor (SsoLoginAuthorizationService).
     *
     * @return IdentitySessionData|false|null the parked identity, false when it expired or no longer reads,
     *                                        or null when none was parked for this user and guard
     */
    public function pullPending(Session $session, int|string $userId, string $guard): IdentitySessionData|false|null
    {
        $pending = $session->pull(self::PENDING_SESSION_KEY);

        $pendingUserId = is_array($pending) ? ($pending['user_id'] ?? null) : null;

        if (! is_array($pending)
            || (! is_int($pendingUserId) && ! is_string($pendingUserId))
            || (string) $pendingUserId !== (string) $userId
            || ($pending['guard'] ?? null) !== $guard) {
            return null;
        }

        if (! is_int($pending['expires_at'] ?? null) || $pending['expires_at'] < Date::now()->getTimestamp()) {
            // The host may still complete its challenge. An expired parked
            // login must never become a local login without logout coverage.
            return false;
        }

        return IdentitySessionData::fromArray($pending['identity'] ?? null) ?? false;
    }

    /**
     * Stores a pulled identity as the session identity, for a login that is allowed.
     *
     * The callback time stays the session's `authenticated_at`: a `sub`-only
     * back-channel logout received while the app's challenge was pending
     * revokes every session authenticated at or before it (BCL §2.6), so a
     * fresher timestamp here would let the user out-run that logout.
     *
     * An identity that no longer reads is stored as a marker: the session
     * middleware then ends the session instead of leaving a login without
     * back-channel coverage.
     */
    public function promote(Session $session, IdentitySessionData|false $identity): void
    {
        $session->put(self::SESSION_KEY, $identity === false ? 'unreadable' : $identity->toArray());
    }

    private function identitySession(AuthenticatedIdentityData $identity): IdentitySessionData
    {
        return new IdentitySessionData(
            issuer: $identity->issuer,
            subject: $identity->subject,
            sessionId: $identity->sessionId,
            idToken: $identity->idToken(),
            authenticatedAt: $identity->callbackStartedAt ?? Date::now()->getTimestamp(),
            formatVersion: IdentitySessionData::FORMAT_VERSION,
            acr: $identity->acr(),
            amr: $identity->amr(),
            authTime: $identity->authTime(),
        );
    }

    /**
     * The identity of the current session, or null for a local login.
     */
    public function current(Session $session): ?IdentitySessionData
    {
        $identity = IdentitySessionData::fromArray($session->get(self::SESSION_KEY));

        // Upgrade on read: a version 1 payload from beta.6 holds the raw
        // id_token and a version 2 one does not name its cipher, so both are
        // rewritten in the current format the first time they are read.
        if ($identity !== null && $identity->formatVersion !== IdentitySessionData::FORMAT_VERSION) {
            $session->put(self::SESSION_KEY, $identity->toArray());
        }

        return $identity;
    }

    public function forget(Session $session): void
    {
        $session->forget(self::SESSION_KEY);
    }
}

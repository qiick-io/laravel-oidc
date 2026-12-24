<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\DetectsConcurrencyErrors;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Qiick\Oidc\Data\IdentitySessionData;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Events\OidcLogoutReceivedEvent;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use RuntimeException;
use Throwable;

/**
 * Remembers OIDC logouts until every local session they concern has expired,
 * and answers whether a local session was logged out.
 *
 * Source of truth is `oidc_logout_revocations`. The
 * cache is only an accelerator: a miss never means "not revoked", and a
 * failed table read fails closed (treated as revoked). A unique key per
 * issuer enforces BCL §2.6 replay protection and FCL §2 idempotence.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class SessionRevocationService
{
    use DetectsConcurrencyErrors;

    /** At most about three seconds of waiting. */
    private const int DATABASE_WRITE_ATTEMPTS = 6;

    public function __construct(
        private CacheRepository $cache,
        private int $revocationSeconds,
        private Dispatcher $events,
        private int $leewaySeconds,
    ) {}

    /**
     * Persist the revocation before rotating the remember token, warming the
     * cache and dispatching OidcLogoutReceivedEvent. A front-channel notice
     * for an active revocation acknowledges it without restarting its lifetime.
     *
     * @throws InvalidTokenException when the logout token jti was already used
     */
    public function revoke(LogoutTokenData $logoutToken): void
    {
        $receivedAt = Date::now('UTC');
        $expiresAt = $this->expiresAt($receivedAt->getTimestamp(), $logoutToken->expiresAt);
        $replayKeys = self::replayKeys($logoutToken);
        $replayKey = $replayKeys[0] ?? null;
        $hasFrontChannelReplayKey = $logoutToken->tokenId === null && $replayKey !== null;

        try {
            $isRecorded = $this->retryWhileLocked(fn (): bool => DB::transaction(function () use ($logoutToken, $receivedAt, $expiresAt, $replayKey, $replayKeys, $hasFrontChannelReplayKey): bool {
                if ($hasFrontChannelReplayKey) {
                    // Use a new row ID so an overlapping prune of the expired row
                    // cannot delete the renewed revocation.
                    OidcLogoutRevocation::query()->where('issuer', $logoutToken->issuer)
                        ->whereIn('replay_key', $replayKeys)
                        ->where('expires_at', '<=', $receivedAt)
                        ->delete();
                }

                // A row written in a legacy format holds the same claim under
                // another key (and maybe no raw jti, after erasure), so the
                // unique index alone cannot see it.
                $legacyReplayKeys = array_slice($replayKeys, 1);

                if ($legacyReplayKeys !== [] && OidcLogoutRevocation::query()->where('issuer', $logoutToken->issuer)->whereIn('replay_key', $legacyReplayKeys)->exists()) {
                    return false;
                }

                if ($logoutToken->tokenId !== null && $this->hasUnreadableReplayEvidence($logoutToken->issuer)) {
                    throw new InvalidTokenException('logout_token [jti] cannot be checked against a replay key format this release does not know.');
                }

                OidcLogoutRevocation::query()->create([
                    'issuer' => $logoutToken->issuer,
                    'sid' => $logoutToken->sessionId,
                    'sub' => $logoutToken->subject,
                    'jti' => $logoutToken->tokenId,
                    'replay_key' => $replayKey,
                    // Callers set backchannel or frontchannel; the DB default is backchannel.
                    'channel' => $logoutToken->channel,
                    'received_at' => $receivedAt,
                    'expires_at' => Date::createFromTimestamp($expiresAt, 'UTC'),
                ]);

                return true;
            }));
        } catch (UniqueConstraintViolationException) {
            $isRecorded = false;
        }

        if (! $isRecorded) {
            if ($hasFrontChannelReplayKey) {
                return;
            }

            throw new InvalidTokenException('logout_token [jti] was already used.');
        }

        if ($logoutToken->channel === LogoutTokenData::BackChannel && $logoutToken->subject !== null) {
            $this->cycleRememberToken($logoutToken->issuer, $logoutToken->subject);
        }

        // Accelerator only; the table remains the source of truth.
        if ($logoutToken->sessionId !== null) {
            $this->warmCache(self::cacheKey('sid', $logoutToken->issuer, $logoutToken->sessionId), $receivedAt->getTimestamp(), $expiresAt);
        } elseif ($logoutToken->subject !== null) {
            $this->warmCache(self::cacheKey('sub', $logoutToken->issuer, $logoutToken->subject), $receivedAt->getTimestamp(), $expiresAt);
        }

        $this->dispatchLogoutReceived($logoutToken);
    }

    /**
     * SQLite refuses a write at once when another connection writes, so an attempt without a wait
     * fails again. The random part matters: parallel logouts that wait equally long retry in step
     * and lock each other out. Inside a transaction of the app Laravel throws DeadlockException,
     * and only the app can run that transaction again.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $write
     * @return TResult
     */
    private function retryWhileLocked(Closure $write): mixed
    {
        return retry(
            self::DATABASE_WRITE_ATTEMPTS,
            $write,
            fn (int $attempt): int => random_int(25, 50) * 2 ** $attempt,
            fn (Throwable $throwable): bool => ! $throwable instanceof DeadlockException && $this->causedByConcurrencyError($throwable),
        );
    }

    /**
     * Remember cookies can start a new login without an OIDC session.
     * Rotate the token in a separate transaction so failed user writes
     * leave the stored logout effective (Back-Channel Logout 1.0 §2.7).
     */
    private function cycleRememberToken(string $issuer, string $subject): void
    {
        try {
            $user = UserIdentity::query()->where('issuer', $issuer)->where('subject', $subject)->first()?->user;

            if ($user === null || (string) $user->getRememberToken() === '') {
                return;
            }

            $this->retryWhileLocked(fn () => $user->getConnection()->transaction(function () use ($user): void {
                $user->setRememberToken(Str::random(60));
                $user->timestamps = false;

                if (! $user->save()) {
                    throw new RuntimeException('The linked user remember token could not be updated.');
                }
            }));
        } catch (Throwable $throwable) {
            // A database exception can contain the remember token in its bindings.
            Log::warning('OIDC logout remember token rotation failed.', [
                'exception' => $throwable::class,
            ]);
        }
    }

    /**
     * The replay keys of a logout, current format first, then the legacy
     * formats still read: a signed token's `jti` (BCL §2.6 replay check) or a
     * front-channel `sid` (FCL §2 idempotence). An empty list means the
     * logout has no replay key.
     *
     * The current format names its version, claim and digest
     * (`v2:jti:sha256:<hex>`, `v2:sid:sha256:<hex>`), so a later digest is
     * a new prefix in the same column, never a migration. The legacy
     * formats are pinned here for as long as a row written by beta.9 or
     * earlier can live (`oidc.backchannel_logout.max_retention_seconds`):
     * bare SHA-256 hex of the `jti`, and `front:` plus SHA-224 hex of the
     * `sid`. docs/stored-formats.md says when one can be dropped.
     *
     * @return list<string>
     */
    public static function replayKeys(LogoutTokenData $logoutToken): array
    {
        if ($logoutToken->tokenId !== null) {
            return ['v2:jti:sha256:'.hash('sha256', $logoutToken->tokenId), hash('sha256', $logoutToken->tokenId)];
        }

        if ($logoutToken->channel === LogoutTokenData::FrontChannel && $logoutToken->sessionId !== null) {
            return ['v2:sid:sha256:'.hash('sha256', $logoutToken->sessionId), 'front:'.hash('sha224', $logoutToken->sessionId)];
        }

        return [];
    }

    /**
     * Whether an active signed revocation of this issuer is only findable by a
     * replay key in a version this release cannot compute (written by a newer
     * release, with its raw `jti` erased). Such a row may hold this very token,
     * so the token is refused rather than accepted as new (fail closed, BCL
     * §2.6). Only an unsupported rollback leaves such rows behind
     * (docs/stored-formats.md); a row that still holds its `jti` is covered by
     * the unique (`issuer`, `jti`) index.
     */
    private function hasUnreadableReplayEvidence(string $issuer): bool
    {
        return OidcLogoutRevocation::query()
            ->where('issuer', $issuer)
            ->whereNull('jti')
            ->where('replay_key', 'like', 'v%')
            ->where('replay_key', 'not like', 'v2:%')
            ->where('expires_at', '>', Date::now('UTC'))
            ->exists();
    }

    /**
     * Tells the app about a stored logout. The logout is already committed,
     * so an app listener that throws must not turn it into an error answer:
     * the IdP would retry and hit the replay check. The failure is logged
     * without the token or the sid.
     */
    private function dispatchLogoutReceived(LogoutTokenData $logoutToken): void
    {
        try {
            $this->events->dispatch(new OidcLogoutReceivedEvent(
                channel: $logoutToken->channel,
                issuer: $logoutToken->issuer,
                subject: $logoutToken->subject,
                sessionIdHash: $logoutToken->sessionId !== null ? 'v1:sha256:'.hash('sha256', $logoutToken->sessionId) : null,
            ));
        } catch (Throwable $throwable) {
            Log::error('OidcLogoutReceivedEvent listener failed; the logout itself is stored.', [
                'exception' => $throwable::class,
            ]);
        }
    }

    /**
     * A cache miss falls through to the revocation table. A table read
     * failure fails closed.
     */
    public function isRevoked(IdentitySessionData $identity): bool
    {
        // App repositories can enable SSO at runtime without the boot-time config flag.
        if (! OidcLogoutRevocation::isSessionLifetimeCovered()) {
            return true;
        }

        try {
            if ($identity->sessionId !== null && $this->cache->has(self::cacheKey('sid', $identity->issuer, $identity->sessionId))) {
                return true;
            }

            $subjectRevokedAt = $this->cache->get(self::cacheKey('sub', $identity->issuer, $identity->subject));

            if (is_int($subjectRevokedAt) && $identity->authenticatedAt <= $subjectRevokedAt) {
                return true;
            }
        } catch (Throwable $throwable) {
            Log::warning('OIDC logout revocation cache read failed; checking the table.', [
                'exception' => $throwable::class,
            ]);
        }

        try {
            return $this->isRevokedInTable($identity);
        } catch (Throwable $throwable) {
            // Database exception messages can contain the subject and SID bindings.
            Log::warning('OIDC logout revocation table read failed; treating session as revoked.', [
                'exception' => $throwable::class,
            ]);

            return true;
        }
    }

    /**
     * Only the table may answer "not revoked".
     *
     * @throws Throwable when the database cannot be read
     */
    private function isRevokedInTable(IdentitySessionData $identity): bool
    {
        $now = Date::now('UTC');

        if ($identity->sessionId !== null) {
            $sessionRevocation = OidcLogoutRevocation::query()
                ->where('issuer', $identity->issuer)
                ->where('sid', $identity->sessionId)
                ->where('expires_at', '>', $now)
                ->orderByDesc('received_at')
                ->first();

            if ($sessionRevocation !== null) {
                $this->warmCache(
                    self::cacheKey('sid', $identity->issuer, $identity->sessionId),
                    $sessionRevocation->received_at->getTimestamp(),
                    $sessionRevocation->expires_at->getTimestamp(),
                );

                return true;
            }
        }

        $subjectRevocations = OidcLogoutRevocation::query()
            ->where('issuer', $identity->issuer)
            ->where('sub', $identity->subject)
            ->where('expires_at', '>', $now)
            ->where('received_at', '>=', Date::createFromTimestamp($identity->authenticatedAt, 'UTC'));

        // BCL 2.7: An ID token without a sid has only the subject to
        // correlate with the logout, even when the logout includes a sid.
        if ($identity->sessionId !== null) {
            $subjectRevocations->whereNull('sid');
        }

        $subjectRevocation = $subjectRevocations->orderByDesc('received_at')->first();

        // A sid-scoped logout must never populate the shared subject key.
        if ($subjectRevocation !== null && $subjectRevocation->sid === null) {
            $this->warmCache(
                self::cacheKey('sub', $identity->issuer, $identity->subject),
                $subjectRevocation->received_at->getTimestamp(),
                $subjectRevocation->expires_at->getTimestamp(),
            );

        }

        return $subjectRevocation !== null;
    }

    /**
     * Fixed at write time: max(received + configured revocation lifetime,
     * token exp + max(120 s, clock leeway)). The validator accepts a token
     * until exp + leeway, so the row, whose unique (issuer, jti) refuses a
     * replay, must outlive that. The configured lifetime is already the max
     * of `oidc.backchannel_logout.revocation_ttl_seconds` and `session.lifetime`;
     * prune deletes by this stored expires_at and never recomputes the TTL.
     */
    private function expiresAt(int $receivedAt, int|float|null $tokenExpiresAt): int
    {
        $latestExpiry = $receivedAt + OidcLogoutRevocation::maximumRetentionSeconds();
        $replayWindowSeconds = max(120, $this->leewaySeconds);

        // BCL §2.6 requires replay protection for as long as a token is accepted.
        // Refuse the token if its window cannot fit in the retention bound.
        if ($tokenExpiresAt !== null && $tokenExpiresAt > $latestExpiry - $replayWindowSeconds) {
            throw new InvalidTokenException('logout_token expiry exceeds oidc.backchannel_logout.max_retention_seconds.');
        }

        $fromRevocationLifetime = $receivedAt + $this->revocationSeconds;
        // JSON NumericDate values can be fractional (RFC 7519). Round up after
        // enforcing the upper bound so an oversized value cannot wrap as an int.
        $fromToken = $tokenExpiresAt !== null ? (int) ceil($tokenExpiresAt + $replayWindowSeconds) : $fromRevocationLifetime;

        return max($fromRevocationLifetime, $fromToken);
    }

    /**
     * Cache until the row's expiry or 24 hours, whichever comes first. A SID
     * can be unattributable during erasure, so a cache entry has a shorter
     * bound than the durable ledger. The stored value is the logout cut-off.
     */
    private function warmCache(string $cacheKey, int $receivedAt, int $expiresAt): void
    {
        $cacheExpiresAt = min($expiresAt, Date::now()->getTimestamp() + 86_400);

        try {
            $this->cache->put($cacheKey, $receivedAt, Date::createFromTimestamp($cacheExpiresAt));
        } catch (Throwable $throwable) {
            Log::warning('OIDC logout revocation cache write failed; the table still covers the session.', [
                'exception' => $throwable::class,
            ]);
        }
    }

    /**
     * One key per issuer and `sid` or `sub`; `$kind` keeps a `sid` and a
     * `sub` with the same value apart.
     *
     * @param  'sid'|'sub'  $kind
     */
    public static function cacheKey(string $kind, string $issuer, string $value): string
    {
        return sprintf('oidc:v1:revoked-%s:%s', $kind, hash('sha256', sprintf('%s|%s', $issuer, $value)));
    }
}

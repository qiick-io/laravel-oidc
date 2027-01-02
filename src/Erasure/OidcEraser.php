<?php

declare(strict_types=1);

namespace Qiick\Oidc\Erasure;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use PDOException;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Events\SubjectErasedEvent;
use Qiick\Oidc\Export\OidcExporter;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\SessionRevocationService;
use RuntimeException;
use SensitiveParameter;

/**
 * Erases locally linked OIDC identities and the logout state attributable to them.
 *
 * @api
 *
 * @phpstan-import-type StoreCounts from ErasureReport
 */
final readonly class OidcEraser
{
    public const string DELETE = 'delete';

    public const string ANONYMISE = 'anonymise';

    private const int LEDGER_BATCH_SIZE = 5000;

    /** Rows or SIDs per query when the person's identities and revocations are read. */
    private const int PAGE_SIZE = 1000;

    /** DynamoDB answers at most 100 keys in one call. */
    private const int CACHE_BATCH_SIZE = 100;

    public function __construct(
        private CacheRepository $cache,
        private Dispatcher $events,
        private string $cacheStoreName,
    ) {}

    /**
     * The app disables sign-in and removes its sessions before calling this eraser.
     * The user row remains owned by the app. Cache eviction and the aggregate event
     * run only after the outermost database transaction commits.
     *
     * @param  list<string>  $publicIds
     * @param  list<string>  $identifiers
     *
     * @throws InvalidArgumentException
     * @throws OrganisationScopeUnsupportedException
     */
    public function erase(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        string $mode,
        #[SensitiveParameter] array $publicIds = [],
        #[SensitiveParameter] array $identifiers = [],
        ?string $organisationId = null,
        bool $dryRun = false,
    ): ErasureReport {
        self::validateSubjectKeys($userId, $userPublicId, $publicIds);

        if (! in_array($mode, [self::DELETE, self::ANONYMISE], true)) {
            throw new InvalidArgumentException('Unknown OIDC erasure mode.');
        }

        foreach ($identifiers as $identifier) {
            if (! is_string($identifier) || trim($identifier) === '') {
                throw new InvalidArgumentException('OIDC erasure identifiers must be non-empty strings.');
            }
        }

        if ($organisationId !== null) {
            throw new OrganisationScopeUnsupportedException('OIDC identity erasure is global.');
        }

        $connection = DB::connection();

        $identitiesOfPerson = UserIdentity::query()
            ->where(function (Builder $query) use ($userId, $publicIds): void {
                $query->where('user_id', $userId)->orWhereIn('public_id', $publicIds);
            })
            ->orderBy('id');

        try {
            // Counted before the subject that corroborates a SID is scrubbed, and before
            // the transaction, so the person's rows are not locked while the ledger is read.
            [$unlinkedCount, $unlinkedCacheCount] = $this->countUnlinkedRevocations($identitiesOfPerson);

            return $connection->transaction(function () use ($connection, $identitiesOfPerson, $unlinkedCount, $unlinkedCacheCount, $mode, $dryRun): ErasureReport {
                // One transaction, read in locked id-ordered pages: the pages bound memory, and the
                // run stays atomic, so the report and the one event keep their meaning after a failure
                // (committed batches would need the resume rules of the fleet erasure contract). The
                // bound keeps the rows the single locking read used to take: none created after this point.
                $identities = (clone $identitiesOfPerson)
                    ->where('id', '<=', self::lastId(UserIdentity::query()->max('id')))
                    ->lockForUpdate()
                    ->lazyById(self::PAGE_SIZE);
                $identityCount = 0;
                $cacheKeys = [];
                $revocations = $this->counts();

                foreach ($identities as $identity) {
                    $identityCount++;
                    $this->eraseRevocations($identity, $mode, $dryRun, $cacheKeys, $revocations);

                    if (! $dryRun) {
                        $this->eraseIdentity($identity, $mode);
                    }
                }

                $cachedKeys = array_values(array_unique($cacheKeys));
                $report = new ErasureReport('qiick/laravel-oidc', $mode, $dryRun, [
                    'user_identities' => $mode === self::DELETE
                        ? $this->counts(deleted: $identityCount)
                        : $this->counts(anonymised: $identityCount),
                    'oidc_logout_revocations' => $revocations,
                    'cleartext:oidc_logout_revocations.sid' => $this->counts(kept: $unlinkedCount),
                    'cleartext:oidc_logout_revocations.replay_key' => $this->counts(kept: $revocations['kept']),
                    'cache:'.$this->cacheStoreName => $this->counts(deleted: count($cachedKeys), kept: $unlinkedCacheCount, keptReason: 'cache_ttl'),
                ]);

                if (! $dryRun) {
                    $connection->afterCommit(function () use ($cachedKeys, $report): void {
                        foreach ($cachedKeys as $cacheKey) {
                            $this->cache->forget($cacheKey);
                        }

                        $this->events->dispatch(new SubjectErasedEvent($report));
                    });
                }

                return $report;
            });
        } catch (PDOException) {
            // QueryException and DeadlockException (inside a caller transaction) include interpolated bindings, including subject IDs.
            throw new RuntimeException('OIDC erasure database operation failed.');
        }
    }

    /**
     * Match session-only rows only within the issuer and only when a subject
     * revocation corroborates the SID without a competing subject
     * ({@see OidcLogoutRevocation::scopeCorroboratingSessionsOf()}). The exporter leaves
     * those rows out, because the inference can change once a competing subject's rows are erased.
     *
     * Every read is an ordered page. The SIDs are paged before the subject's rows change, so
     * erasing those rows cannot change which SIDs are corroborated; erasing a session-only
     * row (no `sub`) never does. The id bound keeps the rows that existed when the old
     * single reads ran, at the start of this method.
     *
     * @param  list<string>  $cacheKeys  only the keys the cache holds, forgotten after commit
     * @param  StoreCounts  $counts
     */
    private function eraseRevocations(UserIdentity $identity, string $mode, bool $dryRun, array &$cacheKeys, array &$counts): void
    {
        $lastRevocationId = self::lastId(OidcLogoutRevocation::query()->max('id'));
        $this->collectCachedKey(SessionRevocationService::cacheKey('sub', $identity->issuer, $identity->subject), $cacheKeys);
        $lastSessionId = null;

        do {
            $sessionIds = OidcLogoutRevocation::query()
                ->corroboratingSessionsOf($identity->issuer, $identity->subject)
                ->toBase()
                ->whereNotNull('sid')
                ->where('id', '<=', $lastRevocationId)
                ->when($lastSessionId !== null, fn (QueryBuilder $query) => $query->where('sid', '>', $lastSessionId))
                ->distinct()
                ->orderBy('sid')
                ->limit(self::PAGE_SIZE)
                ->pluck('sid')
                ->map(fn (mixed $sessionId): string => is_scalar($sessionId) ? (string) $sessionId : '');
            $lastSessionId = $sessionIds->last();

            foreach ($sessionIds as $sessionId) {
                $this->collectCachedKey(SessionRevocationService::cacheKey('sid', $identity->issuer, $sessionId), $cacheKeys);
            }

            if ($sessionIds->isNotEmpty()) {
                // Two indexed reads: one query with OR would read, and on MySQL lock, the issuer's whole ledger.
                $this->eraseRevocationRows(OidcLogoutRevocation::query()
                    ->where('issuer', $identity->issuer)
                    ->whereNull('sub')
                    ->whereIn('sid', $sessionIds->all())
                    ->where('id', '<=', $lastRevocationId), $mode, $dryRun, $counts);
            }
        } while ($sessionIds->count() === self::PAGE_SIZE);

        $this->eraseRevocationRows(OidcLogoutRevocation::query()
            ->where('issuer', $identity->issuer)
            ->where('sub', $identity->subject)
            ->where('id', '<=', $lastRevocationId), $mode, $dryRun, $counts);
    }

    /**
     * @param  Builder<OidcLogoutRevocation>  $revocations
     * @param  StoreCounts  $counts
     */
    private function eraseRevocationRows(Builder $revocations, string $mode, bool $dryRun, array &$counts): void
    {
        // Erased rows leave the filter, so the next id-ordered page starts after them either way.
        foreach ($revocations->lockForUpdate()->lazyById(self::PAGE_SIZE) as $revocation) {
            // A front-channel key derives from the SID and is erased with it.
            $hasReplayEvidence = $revocation->channel === LogoutTokenData::BackChannel && $revocation->replay_key !== null;
            $shouldDelete = $mode === self::DELETE && ! $hasReplayEvidence;
            $counts[$shouldDelete ? 'deleted' : 'anonymised']++;

            if ($hasReplayEvidence) {
                $counts['kept']++;
                $counts['reason'] = 'security_log';
            }

            if ($dryRun) {
                continue;
            }

            $row = OidcLogoutRevocation::query()->toBase()->where('id', $revocation->id);

            if ($shouldDelete) {
                $row->delete();
            } else {
                $row->update([
                    'sub' => null,
                    'sid' => null,
                    'jti' => null,
                    'replay_key' => $hasReplayEvidence ? $revocation->replay_key : null,
                    'metadata' => null,
                ]);
            }
        }
    }

    /**
     * Derive the subject key even without a durable row: pruning can race erasure,
     * and a cache may still hold the last cut-off. Only keys the cache holds are kept
     * until the commit, one short string per cached session of the person.
     *
     * @param  list<string>  $cacheKeys
     */
    private function collectCachedKey(string $cacheKey, array &$cacheKeys): void
    {
        if ($this->cache->has($cacheKey)) {
            $cacheKeys[] = $cacheKey;
        }
    }

    /**
     * Count the session-only rows and the cache entries of SIDs without exactly one
     * corroborating subject. They remain in the issuer's ledger and cache until expiry
     * because the eraser cannot assign them.
     *
     * Anyone can add session-only rows while front-channel logout is on, so the ledger is
     * read in batches along the (issuer, sid) index, and the cache in smaller ones. The
     * person's distinct issuers are paged too.
     *
     * @param  Builder<UserIdentity>  $identitiesOfPerson
     * @return array{int, int}
     */
    private function countUnlinkedRevocations(Builder $identitiesOfPerson): array
    {
        $rowCount = 0;
        $cacheCount = 0;
        $lastIssuer = null;

        do {
            $issuers = (clone $identitiesOfPerson)->toBase()
                ->reorder()
                ->when($lastIssuer !== null, fn (QueryBuilder $query) => $query->where('issuer', '>', $lastIssuer))
                ->distinct()
                ->orderBy('issuer')
                ->limit(self::PAGE_SIZE)
                ->pluck('issuer')
                ->map(fn (mixed $issuer): string => is_scalar($issuer) ? (string) $issuer : '');
            $lastIssuer = $issuers->last();
            [$pageRowCount, $pageCacheCount] = $this->countUnlinkedRevocationsOfIssuers($issuers->values()->all());
            $rowCount += $pageRowCount;
            $cacheCount += $pageCacheCount;
        } while ($issuers->count() === self::PAGE_SIZE);

        return [$rowCount, $cacheCount];
    }

    /**
     * @param  array<int, string>  $issuers
     * @return array{int, int}
     */
    private function countUnlinkedRevocationsOfIssuers(array $issuers): array
    {
        $rowCount = 0;
        $cacheCount = 0;

        foreach ($issuers as $issuer) {
            $lastSessionId = null;

            do {
                $unlinkedSessions = OidcLogoutRevocation::query()->toBase()
                    ->where('issuer', $issuer)
                    ->whereNotNull('sid')
                    ->when($lastSessionId !== null, fn (QueryBuilder $query) => $query->where('sid', '>', $lastSessionId))
                    ->groupBy('sid')
                    ->havingRaw('count(distinct sub) <> 1')
                    ->orderBy('sid')
                    ->limit(self::LEDGER_BATCH_SIZE)
                    ->selectRaw('sid, count(*) - count(sub) as session_only_rows')
                    ->pluck('session_only_rows', 'sid');
                $rowCount += (int) array_sum($unlinkedSessions->all());
                // An array key made an integer of a numeric SID.
                $sessionIds = $unlinkedSessions->keys()->map(fn (int|string $sessionId): string => (string) $sessionId);
                $lastSessionId = $sessionIds->last();

                foreach ($sessionIds->chunk(self::CACHE_BATCH_SIZE) as $sessionIdBatch) {
                    $cacheKeys = $sessionIdBatch->map(fn (string $sessionId): string => SessionRevocationService::cacheKey('sid', $issuer, $sessionId));
                    // On the store: the repository fires one event per key.
                    $cacheCount += count(array_filter($this->cache->getStore()->many($cacheKeys->values()->all()), fn (mixed $value): bool => $value !== null));
                }
            } while ($sessionIds->count() === self::LEDGER_BATCH_SIZE);
        }

        return [$rowCount, $cacheCount];
    }

    private function eraseIdentity(UserIdentity $identity, string $mode): void
    {
        $row = UserIdentity::query()->toBase()->where('id', $identity->id);

        if ($mode === self::DELETE) {
            $row->delete();

            return;
        }

        // The sentinel is not a valid issuer. Fresh UUIDs satisfy the existing
        // unique keys without keeping a join back to the person's original IDs.
        $now = Date::now('UTC');
        $row->update([
            'public_id' => Str::uuid()->toString(),
            'user_id' => null,
            'issuer' => 'erased',
            'subject' => Str::uuid()->toString(),
            'subject_type' => null,
            'provider_key' => UserIdentity::DEFAULT_PROVIDER_KEY,
            'link_method' => null,
            'email_at_link' => null,
            'email_verified_at_link' => null,
            'preferred_username_at_link' => null,
            'name_at_link' => null,
            'last_login_at' => null,
            'last_auth_time_at' => null,
            'last_acr' => null,
            'last_amr' => null,
            'last_id_token_alg' => null,
            'metadata' => null,
            // Never NULL: the link's own dates give way to the erasure time.
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    /**
     * The subject keys the eraser and {@see OidcExporter} both accept: the
     * trust boundary between the product's orchestrator and the package.
     *
     * @internal
     *
     * @param  array<mixed>  $publicIds
     *
     * @throws InvalidArgumentException
     */
    public static function validateSubjectKeys(#[SensitiveParameter] string $userId, #[SensitiveParameter] string $userPublicId, #[SensitiveParameter] array $publicIds): void
    {
        // The shipped identity owner key is a bigint. Keep textual inputs from
        // being coerced into another user's number on MySQL.
        if (! ctype_digit($userId) || (string) (int) $userId !== $userId) {
            throw new InvalidArgumentException('The OIDC user key must be a decimal integer.');
        }

        foreach ([$userPublicId, ...$publicIds] as $publicId) {
            if (! is_string($publicId) || ! Str::isUuid($publicId)) {
                throw new InvalidArgumentException('OIDC erasure public IDs must be UUIDs.');
            }
        }
    }

    private static function lastId(mixed $maximum): int
    {
        // An empty table has no maximum; every id is then above the bound, as no row existed.
        return is_numeric($maximum) ? (int) $maximum : 0;
    }

    /** @return StoreCounts */
    private function counts(int $deleted = 0, int $anonymised = 0, int $kept = 0, string $keptReason = 'security_log'): array
    {
        return ['deleted' => $deleted, 'anonymised' => $anonymised, 'kept' => $kept, 'reason' => $kept > 0 ? $keptReason : null];
    }
}

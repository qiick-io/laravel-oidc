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
            // One cutoff for the whole run: the count of unassignable rows, the attribution of
            // SIDs and the removal all ignore ledger rows written after it, so the report
            // matches what is erased. No maximum (an empty ledger) compares as NULL and matches nothing.
            $revocationCutoff = OidcLogoutRevocation::query()->max('id');
            // Counted before the subject that corroborates a SID is scrubbed, and before
            // the transaction, so the person's rows are not locked while the ledger is read.
            [$unlinkedCount, $unlinkedCacheCount] = $this->countUnlinkedRevocations($identitiesOfPerson, $revocationCutoff);

            return $connection->transaction(function () use ($connection, $identitiesOfPerson, $revocationCutoff, $unlinkedCount, $unlinkedCacheCount, $mode, $dryRun): ErasureReport {
                // One transaction, read in locked id-ordered pages: the pages bound memory, and the
                // run stays atomic, so the report and the one event keep their meaning after a failure
                // (committed batches would need the resume rules of the fleet erasure contract). The
                // bound keeps the rows the single locking read used to take: none created after this point.
                $identities = (clone $identitiesOfPerson)
                    // No maximum (an empty table) compares as NULL and matches nothing, as no row existed.
                    ->whereRaw('id <= ?', [UserIdentity::query()->max('id')])
                    ->lockForUpdate()
                    ->lazyById(self::PAGE_SIZE);
                $identityCount = 0;
                $cacheKeys = [];
                $revocations = $this->counts();

                foreach ($identities as $identity) {
                    $identityCount++;
                    $this->eraseRevocations($identity, $revocationCutoff, $mode, $dryRun, $cacheKeys, $revocations);

                    if (! $dryRun) {
                        $this->eraseIdentity($identity, $mode);
                    }
                }

                // Checked after the writes, as a durable logout can warm its entry while they run.
                $cachedKeys = array_filter(
                    array_unique($cacheKeys),
                    fn (string $cacheKey): bool => $this->cache->has($cacheKey),
                );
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
     * The SIDs are read once, before any write, and every read of the ledger, the competing
     * subjects included, stops at the run's cutoff: on Read Committed a row committed later
     * would otherwise change the attribution between reads, or between the count and the removal.
     * The rows are then erased in id-ordered pages.
     *
     * @param  mixed  $revocationCutoff  the ledger's highest id when the run started, null for an empty ledger
     * @param  list<string>  $cacheKeys  every key the person's rows lead to, filtered after the writes
     * @param  StoreCounts  $counts
     */
    private function eraseRevocations(UserIdentity $identity, mixed $revocationCutoff, string $mode, bool $dryRun, array &$cacheKeys, array &$counts): void
    {
        // shortcut: one unpaged read of the subject's distinct SIDs, so the attribution is one
        // consistent snapshot inside the erasure (develop read them the same way). Limit: one
        // subject's distinct SIDs, as strings, are held in memory. Upgrade to a snapshot table
        // of the attributed SIDs if a subject can reach about 100,000 SIDs.
        // The corroboration of OidcLogoutRevocation::scopeCorroboratingSessionsOf(), with the cutoff on both sides.
        $sessionIds = OidcLogoutRevocation::query()
            ->where('issuer', $identity->issuer)
            ->where('sub', $identity->subject)
            ->whereRaw('id <= ?', [$revocationCutoff])
            ->whereNotExists(OidcLogoutRevocation::query()->from('oidc_logout_revocations as competing')
                ->whereColumn('competing.issuer', 'oidc_logout_revocations.issuer')
                ->whereColumn('competing.sid', 'oidc_logout_revocations.sid')
                ->where('competing.sub', '<>', $identity->subject)
                ->whereRaw('competing.id <= ?', [$revocationCutoff]))
            ->whereNotNull('sid')
            ->distinct()
            ->get(['sid'])
            ->map(fn (OidcLogoutRevocation $revocation): string => (string) $revocation->sid);
        // Derive the subject key even without a durable row: pruning can
        // race erasure, and a cache may still hold the last cut-off.
        $cacheKeys[] = SessionRevocationService::cacheKey('sub', $identity->issuer, $identity->subject);

        foreach ($sessionIds as $sessionId) {
            $cacheKeys[] = SessionRevocationService::cacheKey('sid', $identity->issuer, $sessionId);
        }

        // Two indexed reads: one query with OR would read, and on MySQL lock, the issuer's whole ledger.
        $this->eraseRevocationRows(OidcLogoutRevocation::query()
            ->where('issuer', $identity->issuer)
            ->where('sub', $identity->subject)
            ->whereRaw('id <= ?', [$revocationCutoff]), $mode, $dryRun, $counts);

        foreach ($sessionIds->chunk(self::PAGE_SIZE) as $sessionIdBatch) {
            $this->eraseRevocationRows(OidcLogoutRevocation::query()
                ->where('issuer', $identity->issuer)
                ->whereNull('sub')
                ->whereIn('sid', $sessionIdBatch->values()->all())
                ->whereRaw('id <= ?', [$revocationCutoff]), $mode, $dryRun, $counts);
        }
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
     * Count the session-only rows and the cache entries of SIDs without exactly one
     * corroborating subject. They remain in the issuer's ledger and cache until expiry
     * because the eraser cannot assign them.
     *
     * Anyone can add session-only rows while front-channel logout is on, so the ledger is
     * read in batches along the (issuer, sid) index, and the cache in smaller ones. The
     * person's distinct issuers are paged too.
     *
     * @param  Builder<UserIdentity>  $identitiesOfPerson
     * @param  mixed  $revocationCutoff  the run's cutoff: later ledger rows are not counted
     * @return array{int, int}
     */
    private function countUnlinkedRevocations(Builder $identitiesOfPerson, mixed $revocationCutoff): array
    {
        $rowCount = 0;
        $cacheCount = 0;
        $lastIssuer = null;

        do {
            $issuers = (clone $identitiesOfPerson)
                ->reorder()
                ->when($lastIssuer !== null, fn (Builder $query) => $query->where('issuer', '>', $lastIssuer))
                ->distinct()
                ->orderBy('issuer')
                ->limit(self::PAGE_SIZE)
                ->get(['issuer'])
                ->map(fn (UserIdentity $identity): string => $identity->issuer);
            $lastIssuer = $issuers->last();
            [$pageRowCount, $pageCacheCount] = $this->countUnlinkedRevocationsOfIssuers($issuers->values()->all(), $revocationCutoff);
            $rowCount += $pageRowCount;
            $cacheCount += $pageCacheCount;
        } while ($issuers->count() === self::PAGE_SIZE);

        return [$rowCount, $cacheCount];
    }

    /**
     * @param  array<int, string>  $issuers
     * @param  mixed  $revocationCutoff  the run's cutoff: later ledger rows are not counted
     * @return array{int, int}
     */
    private function countUnlinkedRevocationsOfIssuers(array $issuers, mixed $revocationCutoff): array
    {
        $rowCount = 0;
        $cacheCount = 0;

        foreach ($issuers as $issuer) {
            $lastSessionId = null;

            do {
                $unlinkedSessions = OidcLogoutRevocation::query()->toBase()
                    ->where('issuer', $issuer)
                    ->whereRaw('id <= ?', [$revocationCutoff])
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

    /** @return StoreCounts */
    private function counts(int $deleted = 0, int $anonymised = 0, int $kept = 0, string $keptReason = 'security_log'): array
    {
        return ['deleted' => $deleted, 'anonymised' => $anonymised, 'kept' => $kept, 'reason' => $kept > 0 ? $keptReason : null];
    }
}

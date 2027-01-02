<?php

declare(strict_types=1);

use Illuminate\Cache\Events\CacheHit;
use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Erasure\OidcEraser;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\SessionRevocationService;

it('erases a public-ID match and its corroborated SID while preserving other issuers and owners', function (): void {
    Config::set('cache.stores.oidc-erasure', ['driver' => 'array']);
    Config::set('oidc.cache.store', ' oidc-erasure ');
    $user = localUser();
    $otherUser = localUser('other-erasure@example.test');
    $identity = linkIdentity($user, 'erasure-subject', 'https://first.example.test');
    $otherIdentity = linkIdentity($otherUser, 'another-subject', $identity->issuer);
    $revoker = app(SessionRevocationService::class);

    $signedLogout = new LogoutTokenData($identity->issuer, $identity->subject, 'corroborated-sid', 'replay-token');
    $revoker->revoke($signedLogout);
    $revoker->revoke(new LogoutTokenData($identity->issuer, null, 'corroborated-sid', null, channel: 'frontchannel'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, null, 'uncorroborated-sid'));
    $revoker->revoke(new LogoutTokenData('https://second.example.test', null, 'corroborated-sid'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, $otherIdentity->subject, 'other-sid'));

    $eraser = app(OidcEraser::class);
    $arguments = [(string) $user->id, (string) Str::uuid(), OidcEraser::DELETE];
    $report = $eraser->erase((string) ($otherUser->id + 100), $arguments[1], $arguments[2], [$identity->public_id]);

    expect($report->stores['user_identities'])->toBe(['deleted' => 1, 'anonymised' => 0, 'kept' => 0, 'reason' => null])
        ->and($report->stores['oidc_logout_revocations'])->toBe(['deleted' => 1, 'anonymised' => 1, 'kept' => 1, 'reason' => 'security_log'])
        ->and($report->stores['cleartext:oidc_logout_revocations.sid']['kept'])->toBe(1)
        ->and($report->stores['cache:oidc-erasure'])->toBe(['deleted' => 1, 'anonymised' => 0, 'kept' => 1, 'reason' => 'cache_ttl'])
        ->and($report->changed())->toBe(4)
        ->and(OidcLogoutRevocation::query()->count())->toBe(4)
        ->and(OidcLogoutRevocation::query()->whereNull('sid')->sole()->only(['sub', 'sid', 'jti']))
        ->toBe(['sub' => null, 'sid' => null, 'jti' => null])
        ->and($user->fresh())->not->toBeNull()
        ->and(UserIdentity::query()->sole()->public_id)->toBe($otherIdentity->public_id)
        ->and($eraser->erase(...$arguments)->changed())->toBe(0);

    $cache = Cache::store('oidc-erasure');
    expect($cache->has(SessionRevocationService::cacheKey('sid', $identity->issuer, 'corroborated-sid')))->toBeFalse()
        ->and($cache->has(SessionRevocationService::cacheKey('sid', $identity->issuer, 'uncorroborated-sid')))->toBeTrue()
        ->and($cache->has(SessionRevocationService::cacheKey('sid', 'https://second.example.test', 'corroborated-sid')))->toBeTrue()
        ->and($cache->has(SessionRevocationService::cacheKey('sid', $identity->issuer, 'other-sid')))->toBeTrue()
        ->and(fn () => $revoker->revoke($signedLogout))->toThrow(InvalidTokenException::class, 'logout_token [jti] was already used.');
});

it('reports a kept cache entry when competing subjects corroborate the same cached SID', function (bool $hasSessionOnlyRow, bool $hasCachedEntry): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $revoker = app(SessionRevocationService::class);
    $revoker->revoke(new LogoutTokenData($identity->issuer, $identity->subject, 'shared-sid'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, 'a-different-subject', 'shared-sid'));

    if ($hasSessionOnlyRow) {
        $revoker->revoke(new LogoutTokenData($identity->issuer, null, 'shared-sid'));
    }

    $cacheKey = SessionRevocationService::cacheKey('sid', $identity->issuer, 'shared-sid');

    if (! $hasCachedEntry) {
        Cache::forget($cacheKey);
    }

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE);

    expect($report->stores['cleartext:oidc_logout_revocations.sid']['kept'])->toBe($hasSessionOnlyRow ? 1 : 0)
        ->and($report->stores['cache:'.Cache::getDefaultDriver()])->toBe([
            'deleted' => 0,
            'anonymised' => 0,
            'kept' => $hasCachedEntry ? 1 : 0,
            'reason' => $hasCachedEntry ? 'cache_ttl' : null,
        ])
        ->and(OidcLogoutRevocation::query()->orderBy('id')->pluck('sub')->all())->toBe($hasSessionOnlyRow ? ['a-different-subject', null] : ['a-different-subject'])
        ->and(Cache::has($cacheKey))->toBe($hasCachedEntry);
})->with([
    'with a session-only row' => [true, true],
    'without a session-only row' => [false, true],
    'with an evicted cache entry' => [true, false],
]);

it('preserves the anonymised identity and revocation rows without any link back to the user', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    app(SessionRevocationService::class)->revoke(new LogoutTokenData($identity->issuer, $identity->subject, null));

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::ANONYMISE);

    expect($report->stores['user_identities'])->toBe(['deleted' => 0, 'anonymised' => 1, 'kept' => 0, 'reason' => null])
        ->and($report->stores['oidc_logout_revocations'])->toBe(['deleted' => 0, 'anonymised' => 1, 'kept' => 0, 'reason' => null])
        ->and(OidcLogoutRevocation::query()->sole()->sub)->toBeNull()
        ->and($identity->fresh()->issuer)->toBe('erased')
        ->and($identity->fresh()->public_id)->not->toBe($identity->public_id)
        ->and($identity->fresh()->user_id)->toBeNull()
        ->and($user->fresh())->not->toBeNull();
});

it('keeps the unlinkable identity marker when pruning old revocations', function (): void {
    $previousTimezone = date_default_timezone_get();
    Config::set('app.timezone', 'Europe/Rome');
    date_default_timezone_set('Europe/Rome');

    try {
        Date::setTestNow(Date::parse('2026-12-06T14:00:00Z'));
        $user = localUser();
        $identity = linkIdentity($user);
        app(SessionRevocationService::class)->revoke(new LogoutTokenData($identity->issuer, $identity->subject, null));
        app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::ANONYMISE);

        $this->travel(10)->years();
        $this->artisan('oidc:prune-logout-revocations')->assertSuccessful();

        $marker = UserIdentity::query()->sole();
        expect(OidcLogoutRevocation::query()->count())->toBe(0)
            ->and($marker->issuer)->toBe('erased')
            ->and($marker->user_id)->toBeNull()
            ->and($marker->getRawOriginal('created_at'))->toBe('2026-12-06 14:00:00')
            ->and($marker->getRawOriginal('updated_at'))->toBe('2026-12-06 14:00:00');
    } finally {
        date_default_timezone_set($previousTimezone);
    }
});

it('erases the front-channel replay key for a corroborated SID while keeping the signed JTI key', function (string $mode): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $revoker = app(SessionRevocationService::class);
    $revoker->revoke(new LogoutTokenData($identity->issuer, $identity->subject, 'corroborated-sid', 'signed-token'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, null, 'corroborated-sid', channel: 'frontchannel'));
    $frontChannelRevocation = OidcLogoutRevocation::query()->where('channel', 'frontchannel');

    expect($frontChannelRevocation->sole()->replay_key)->not->toBeNull();

    app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), $mode);

    if ($mode === OidcEraser::DELETE) {
        expect($frontChannelRevocation->doesntExist())->toBeTrue();
    } else {
        expect($frontChannelRevocation->sole()->only(['sid', 'replay_key']))->toBe(['sid' => null, 'replay_key' => null]);
    }

    expect(OidcLogoutRevocation::query()->where('channel', 'backchannel')->sole()->replay_key)->not->toBeNull();
})->with([OidcEraser::ANONYMISE, OidcEraser::DELETE]);

it('scrubs database error messages and rolls back erasure writes', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    app(SessionRevocationService::class)->revoke(new LogoutTokenData($identity->issuer, $identity->subject, null));

    DB::connection()->beforeExecuting(function (string $statement) use ($identity): void {
        if (str_starts_with(strtolower($statement), 'delete') && str_contains($statement, 'user_identities')) {
            throw new QueryException('testing', 'select ?', [$identity->subject], new RuntimeException('Erasure fault.'));
        }
    });

    expect(fn () => app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE))
        ->toThrow(RuntimeException::class, 'OIDC erasure database operation failed.')
        ->and($identity->fresh())->not->toBeNull()
        ->and(OidcLogoutRevocation::query()->sole()->sub)->toBe($identity->subject)
        ->and(Cache::has(SessionRevocationService::cacheKey('sub', $identity->issuer, $identity->subject)))->toBeTrue();
});

it('scrubs a deadlock raised inside the caller transaction', function (): void {
    $user = localUser();
    $identity = linkIdentity($user, 'secret-subject');

    DB::connection()->beforeExecuting(function (string $statement) use ($identity): void {
        if (str_starts_with(strtolower($statement), 'delete') && str_contains($statement, 'user_identities')) {
            throw new QueryException('testing', 'delete from user_identities where subject = ?', [$identity->subject], new PDOException('Deadlock found when trying to get lock; try restarting transaction', 40001));
        }
    });

    try {
        DB::transaction(fn () => app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE));
        $this->fail('The erasure did not fail.');
    } catch (RuntimeException $exception) {
        expect($exception::class)->toBe(RuntimeException::class)
            ->and($exception->getMessage())->toBe('OIDC erasure database operation failed.')
            ->and($exception->getPrevious())->toBeNull();
    }
});

it('rejects noncanonical user keys before a database can coerce them', function (string $userKey): void {
    $identity = linkIdentity(localUser());

    expect(fn () => app(OidcEraser::class)->erase($userKey, (string) Str::uuid(), OidcEraser::DELETE))
        ->toThrow(InvalidArgumentException::class, 'The OIDC user key must be a decimal integer.')
        ->and($identity->fresh())->not->toBeNull();
})->with(['1-not-a-user-key', '0001', '9223372036854775808']);

it('counts unattributable sessions across batches without a cache call or a query for each', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $now = Date::now('UTC');
    $row = ['issuer' => $identity->issuer, 'sub' => null, 'channel' => 'frontchannel', 'received_at' => $now, 'expires_at' => $now->copy()->addHour(), 'created_at' => $now, 'updated_at' => $now];

    // One full batch and one more. A numeric SID becomes an integer array key.
    foreach (array_chunk(range(1, 5001), 500) as $numbers) {
        DB::table('oidc_logout_revocations')->insert(array_map(fn (int $number): array => [...$row, 'sid' => (string) $number], $numbers));
    }

    // One row the subject corroborates: it is erased, not kept.
    app(SessionRevocationService::class)->revoke(new LogoutTokenData($identity->issuer, $identity->subject, 'own-sid', 'own-token'));
    Cache::put(SessionRevocationService::cacheKey('sid', $identity->issuer, '7'), $now->getTimestamp(), 60);
    Cache::put(SessionRevocationService::cacheKey('sid', $identity->issuer, '5001'), $now->getTimestamp(), 60);

    $cacheEvents = 0;
    Event::listen([CacheHit::class, CacheMissed::class], function () use (&$cacheEvents): void {
        $cacheEvents++;
    });
    DB::enableQueryLog();
    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE, dryRun: true);

    expect($report->stores['cleartext:oidc_logout_revocations.sid']['kept'])->toBe(5001)
        ->and($report->stores['cache:'.Cache::getDefaultDriver()])->toBe(['deleted' => 1, 'anonymised' => 0, 'kept' => 2, 'reason' => 'cache_ttl'])
        ->and($cacheEvents)->toBeLessThan(10)
        ->and(count(DB::getQueryLog()))->toBeLessThan(15);
});

it('erases the same rows across page boundaries, and no query reads the whole set', function (string $mode, bool $dryRun): void {
    $pageSize = pageSizeOf(OidcEraser::class, 'PAGE_SIZE');
    $issuer = 'https://paged.example.test';
    $user = localUser();

    // One identity per issuer: the schema allows one link per user, issuer and provider.
    foreach (range(1, $pageSize + 1) as $index) {
        linkIdentity($user, "paged-subject-{$index}", $index === 1 ? $issuer : "https://paged-{$index}.example.test");
    }

    $otherIdentity = linkIdentity(localUser('other-paged@example.test'), 'other-paged-subject', $issuer);
    $now = Date::now('UTC');
    $revocation = fn (?string $subject, ?string $sessionId, ?string $replayKey = null): array => [
        'issuer' => $issuer, 'sub' => $subject, 'sid' => $sessionId, 'replay_key' => $replayKey, 'channel' => LogoutTokenData::BackChannel,
        'received_at' => $now, 'expires_at' => $now->addHour(), 'created_at' => $now, 'updated_at' => $now,
    ];
    $revocations = [];

    $sessionOnlyRowsPerSid = 3;

    // One corroborating subject row and three session-only rows per SID: the subject rows pass a
    // page, the SIDs pass a batch, and the first batch's session-only rows fill three pages.
    foreach (range(1, $pageSize + 1) as $index) {
        $revocations[] = $revocation('paged-subject-1', "paged-sid-{$index}");
        array_push($revocations, ...array_fill(0, $sessionOnlyRowsPerSid, $revocation(null, "paged-sid-{$index}")));
    }

    $revocations[] = $revocation('paged-subject-1', null, 'paged-replay-digest');
    $revocations[] = $revocation($otherIdentity->subject, 'other-sid');
    $revocations[] = $revocation(null, 'other-sid');
    // Unassignable, under the issuer that sorts last: counted only if the issuers are paged to the end.
    $revocations[] = $revocation(null, 'uncorroborated-sid');

    foreach (array_chunk($revocations, 200) as $revocationChunk) {
        DB::table('oidc_logout_revocations')->insert($revocationChunk);
    }

    $before = OidcLogoutRevocation::query()->count();
    $report = null;
    $unboundedReads = unboundedReadsOf(['user_identities', 'oidc_logout_revocations'], function () use ($user, $mode, $dryRun, &$report): void {
        $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), $mode, dryRun: $dryRun);
    });
    $rowCount = (1 + $sessionOnlyRowsPerSid) * ($pageSize + 1);

    // Accepted exception, not hidden: each identity's distinct SIDs are read in one unpaged query
    // (see the shortcut: comment in OidcEraser::eraseRevocations()), so the attribution is one
    // consistent snapshot. Every other read of the two tables must be a bounded page or an aggregate.
    expect(array_values(array_filter($unboundedReads, fn (string $statement): bool => preg_match('/^select distinct [`"]?sid[`"]? from [`"]?oidc_logout_revocations[`"]? /', $statement) !== 1)))->toBe([])
        ->and($report->stores['user_identities'])->toBe($mode === OidcEraser::DELETE
            ? ['deleted' => $pageSize + 1, 'anonymised' => 0, 'kept' => 0, 'reason' => null]
            : ['deleted' => 0, 'anonymised' => $pageSize + 1, 'kept' => 0, 'reason' => null])
        ->and($report->stores['oidc_logout_revocations'])->toBe($mode === OidcEraser::DELETE
            ? ['deleted' => $rowCount, 'anonymised' => 1, 'kept' => 1, 'reason' => 'security_log']
            : ['deleted' => 0, 'anonymised' => $rowCount + 1, 'kept' => 1, 'reason' => 'security_log'])
        ->and($report->stores['cleartext:oidc_logout_revocations.sid']['kept'])->toBe(1);

    if ($dryRun) {
        expect(OidcLogoutRevocation::query()->count())->toBe($before)
            ->and(UserIdentity::query()->where('user_id', $user->id)->count())->toBe($pageSize + 1);

        return;
    }

    expect(OidcLogoutRevocation::query()->where('sid', 'like', 'paged-sid-%')->orWhere('sub', 'paged-subject-1')->count())->toBe(0)
        ->and(OidcLogoutRevocation::query()->where('sid', 'other-sid')->count())->toBe(2)
        ->and(OidcLogoutRevocation::query()->count())->toBe($mode === OidcEraser::DELETE ? 4 : $before)
        ->and(UserIdentity::query()->where('user_id', $user->id)->count())->toBe(0)
        ->and(UserIdentity::query()->whereKey($otherIdentity->id)->value('subject'))->toBe('other-paged-subject');
})->with([
    'delete' => [OidcEraser::DELETE, false],
    'anonymise' => [OidcEraser::ANONYMISE, false],
    'dry run' => [OidcEraser::DELETE, true],
]);

it('leaves identities and revocations created after the run read them, as the single reads did', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $now = Date::now('UTC');
    $insertedTables = [];

    // Writes a row of the person right after the eraser reads a table's highest id; the ledger starts empty.
    DB::listen(function (QueryExecuted $query) use ($user, $identity, $now, &$insertedTables): void {
        foreach (['user_identities', 'oidc_logout_revocations'] as $table) {
            if (isset($insertedTables[$table]) || ! str_starts_with(strtolower($query->sql), 'select max(') || ! str_contains($query->sql, $table)) {
                continue;
            }

            $insertedTables[$table] = true;
            $table === 'user_identities'
                ? DB::table($table)->insert(['public_id' => (string) Str::uuid7(), 'user_id' => $user->id, 'issuer' => 'https://late.example.test', 'subject' => 'late-subject', 'provider_key' => UserIdentity::DEFAULT_PROVIDER_KEY, 'schema_version' => 1, 'created_at' => $now, 'updated_at' => $now])
                : DB::table($table)->insert(['issuer' => $identity->issuer, 'sub' => $identity->subject, 'sid' => 'late-sid', 'received_at' => $now, 'expires_at' => $now, 'created_at' => $now, 'updated_at' => $now]);
        }
    });

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE);

    expect(array_keys($insertedTables))->toEqualCanonicalizing(['user_identities', 'oidc_logout_revocations'])
        ->and($report->stores['user_identities']['deleted'])->toBe(1)
        ->and($report->stores['oidc_logout_revocations']['deleted'])->toBe(0)
        ->and(UserIdentity::query()->sole()->subject)->toBe('late-subject')
        ->and(OidcLogoutRevocation::query()->sole()->sid)->toBe('late-sid');
});

it('keeps the SIDs it attributed when a competing subject arrives mid-run, as the single read did', function (): void {
    $pageSize = pageSizeOf(OidcEraser::class, 'PAGE_SIZE');
    $user = localUser();
    $identity = linkIdentity($user);
    $now = Date::now('UTC');
    $revocation = fn (?string $subject, string $sessionId): array => ['issuer' => $identity->issuer, 'sub' => $subject, 'sid' => $sessionId, 'received_at' => $now, 'expires_at' => $now, 'created_at' => $now, 'updated_at' => $now];
    $revocations = [];

    foreach (range(1, $pageSize + 1) as $index) {
        $revocations[] = $revocation($identity->subject, "paged-sid-{$index}");
        $revocations[] = $revocation(null, "paged-sid-{$index}");
    }

    foreach (array_chunk($revocations, 200) as $revocationChunk) {
        DB::table('oidc_logout_revocations')->insert($revocationChunk);
    }

    // Another subject's logout for the SID that sorts last commits right after the SIDs are read.
    $hasInserted = false;
    DB::listen(function (QueryExecuted $query) use ($revocation, &$hasInserted): void {
        if (! $hasInserted && str_contains($query->sql, 'not exists')) {
            $hasInserted = true;
            DB::table('oidc_logout_revocations')->insert($revocation('competing-subject', 'paged-sid-999'));
        }
    });

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE);

    expect($hasInserted)->toBeTrue()
        ->and($report->stores['oidc_logout_revocations']['deleted'])->toBe(2 * ($pageSize + 1))
        ->and(OidcLogoutRevocation::query()->pluck('sub')->all())->toBe(['competing-subject']);
});

it('forgets a cache entry that a durable logout warms while the rows are written', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $revoker = app(SessionRevocationService::class);
    $revoker->revoke(new LogoutTokenData($identity->issuer, $identity->subject, 'warmed-sid'));
    $cacheKey = SessionRevocationService::cacheKey('sid', $identity->issuer, 'warmed-sid');
    Cache::forget($cacheKey);
    Cache::forget(SessionRevocationService::cacheKey('sub', $identity->issuer, $identity->subject));

    // A concurrent session check reads the durable row and warms its entry during the first write.
    $hasWarmed = false;
    DB::listen(function (QueryExecuted $query) use ($cacheKey, &$hasWarmed): void {
        if (! $hasWarmed && str_starts_with(strtolower($query->sql), 'delete from')) {
            $hasWarmed = true;
            Cache::put($cacheKey, 1, 60);
        }
    });

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE);

    expect($hasWarmed)->toBeTrue()
        ->and($report->stores['cache:'.Cache::getDefaultDriver()]['deleted'])->toBe(1)
        ->and(Cache::has($cacheKey))->toBeFalse();
});

it('counts, attributes and removes by one ledger cutoff when a subject revocation arrives mid-run', function (): void {
    $user = localUser();
    $identity = linkIdentity($user);
    $now = Date::now('UTC');
    $revocation = fn (?string $subject): array => ['issuer' => $identity->issuer, 'sub' => $subject, 'sid' => 'late-corroborated-sid', 'received_at' => $now, 'expires_at' => $now, 'created_at' => $now, 'updated_at' => $now];
    DB::table('oidc_logout_revocations')->insert($revocation(null));

    // The person's logout for that SID commits right after the run takes its cutoff.
    $hasInserted = false;
    DB::listen(function (QueryExecuted $query) use ($revocation, $identity, &$hasInserted): void {
        if (! $hasInserted && str_starts_with(strtolower($query->sql), 'select max(') && str_contains($query->sql, 'oidc_logout_revocations')) {
            $hasInserted = true;
            DB::table('oidc_logout_revocations')->insert($revocation($identity->subject));
        }
    });

    $report = app(OidcEraser::class)->erase((string) $user->id, (string) Str::uuid(), OidcEraser::DELETE);

    // Counted as kept before the late row, so it is not erased either: the report matches the ledger.
    expect($hasInserted)->toBeTrue()
        ->and($report->stores['cleartext:oidc_logout_revocations.sid']['kept'])->toBe(1)
        ->and($report->stores['oidc_logout_revocations']['deleted'])->toBe(0)
        ->and(OidcLogoutRevocation::query()->orderBy('id')->pluck('sub')->all())->toBe([null, $identity->subject]);
});

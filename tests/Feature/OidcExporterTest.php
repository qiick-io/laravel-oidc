<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Oidc\Data\LogoutTokenData;
use Qiick\Oidc\Erasure\OidcEraser;
use Qiick\Oidc\Erasure\OrganisationScopeUnsupportedException;
use Qiick\Oidc\Export\OidcExporter;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Standards\Erasure\Support\ErasureFixture;

/*
 * F37 exporter conformance: OidcExporter mirrors OidcEraser. The E-style checks
 * below seed the person of the erasure fixture (tests/Erasure/fixture.php), so
 * a store or personal column added there and missing here fails this file.
 */

foreach (glob(dirname(__DIR__).'/Erasure/Support/*.php') ?: [] as $supportFile) {
    require_once $supportFile;
}

function erasureFixture(): ErasureFixture
{
    return require dirname(__DIR__).'/Erasure/fixture.php';
}

/** Columns the export leaves out on purpose: internal bigint keys and the token digest. */
const EXPORT_EXCLUDED_COLUMNS = ['id', 'user_id', 'replay_key', 'schema_version'];

it('X1: exports exactly the stores the eraser reports on', function (): void {
    $fixture = erasureFixture();
    $person = $fixture->makePerson();
    $fixture->seed($person, null);

    $export = app(OidcExporter::class)->export($person->userId, $person->userPublicId, $person->publicIds);
    $report = app(OidcEraser::class)->erase($person->userId, $person->userPublicId, OidcEraser::DELETE, $person->publicIds, $person->identifiers, dryRun: true);
    // `cache:<store>` and `cleartext:<table>.<column>` are report counters, not stores with rows.
    $erasedTables = array_values(array_filter(array_keys($report->stores), fn (string $store): bool => ! str_starts_with($store, 'cache:') && ! str_starts_with($store, 'cleartext:')));

    expect(array_keys($export))->toBe($erasedTables)
        ->and(array_keys($export))->toBe(array_keys($fixture->tables()))
        ->and(array_column($export, 'basis'))->toBe(['observed', 'observed'])
        ->and(array_values(array_diff(array_keys($report->stores), $erasedTables)))->toBe(['cleartext:oidc_logout_revocations.sid', 'cleartext:oidc_logout_revocations.replay_key', 'cache:oidc-erasure-fixture']);
});

it('X2: returns every personal column of every store, and nothing internal', function (): void {
    $fixture = erasureFixture();
    $person = $fixture->makePerson();
    $fixture->seed($person, null);

    $export = app(OidcExporter::class)->export($person->userId, $person->userPublicId, $person->publicIds);

    foreach ($fixture->tables() as $table => $columns) {
        $exportableColumns = array_values(array_diff(array_keys($columns), EXPORT_EXCLUDED_COLUMNS));
        $personalColumns = array_values(array_diff(array_keys(array_filter($columns, fn (string $kind): bool => $kind === 'personal')), EXPORT_EXCLUDED_COLUMNS));

        expect($export[$table]['rows'])->not->toBeEmpty();

        foreach ($export[$table]['rows'] as $row) {
            // F37: every cell is a JSON scalar or null, never a nested array or an object.
            expect(array_filter($row, fn (mixed $cell): bool => $cell !== null && ! is_scalar($cell)))->toBe([]);
            expect(array_diff($personalColumns, array_keys($row)))->toBe([])
                ->and(array_diff(array_keys($row), $exportableColumns))->toBe([])
                ->and(array_intersect(array_keys($row), EXPORT_EXCLUDED_COLUMNS))->toBe([]);
        }
    }
});

it('X3: carries every identifying value the eraser removes, and no other person\'s', function (): void {
    $fixture = erasureFixture();
    $person = $fixture->makePerson();
    $fixture->seed($person, null);
    $otherPerson = $fixture->makePerson();
    $fixture->seed($otherPerson, null);

    $json = json_encode(app(OidcExporter::class)->export($person->userId, $person->userPublicId, $person->publicIds), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

    foreach ([$person->userPublicId, $person->publicIds[0], ...$person->identifiers, ...$person->otherPersonalValues] as $value) {
        expect($json)->toContain($value);
    }

    // Unique markers only: the random probe IPs of two people can be prefixes of each other.
    foreach ([$otherPerson->userPublicId, ...$otherPerson->publicIds, ...$otherPerson->identifiers] as $value) {
        expect($json)->not->toContain($value);
    }
});

it('X4: writes nothing', function (): void {
    $fixture = erasureFixture();
    $person = $fixture->makePerson();
    $fixture->seed($person, null);
    $statements = [];
    DB::listen(function (QueryExecuted $query) use (&$statements): void {
        $statements[] = strtolower(ltrim($query->sql));
    });

    app(OidcExporter::class)->export($person->userId, $person->userPublicId, $person->publicIds);

    expect($statements)->not->toBeEmpty()
        ->and(array_filter($statements, fn (string $statement): bool => ! str_starts_with($statement, 'select')))->toBe([]);
});

it('X5: has nothing left to export after the person is erased', function (string $mode): void {
    $fixture = erasureFixture();
    $person = $fixture->makePerson();
    $fixture->seed($person, null);

    app(OidcEraser::class)->erase($person->userId, $person->userPublicId, $mode, $person->publicIds, $person->identifiers);
    $export = app(OidcExporter::class)->export($person->userId, $person->userPublicId, $person->publicIds);

    expect($export['user_identities']['rows'])->toBe([])
        ->and($export['oidc_logout_revocations']['rows'])->toBe([]);
})->with([OidcEraser::DELETE, OidcEraser::ANONYMISE]);

it('exports an identity in the documented shape, with UTC instants and JSON strings', function (): void {
    $user = localUser();
    $identity = linkIdentity($user, 'export-subject', 'https://first.example.test');
    $identity->forceFill([
        'subject_type' => 'public',
        'link_method' => 'auto_link',
        'email_at_link' => 'ada@example.test',
        'email_verified_at_link' => true,
        'preferred_username_at_link' => 'ada',
        'name_at_link' => 'Ada Lovelace',
        'last_login_at' => Carbon::parse('2026-11-30 12:00:00', 'UTC'),
        'last_auth_time_at' => Carbon::parse('2026-11-30 11:59:58', 'UTC'),
        'last_acr' => 'urn:example:loa:mfa',
        'last_amr' => ['pwd', 'otp'],
        'last_id_token_alg' => 'RS256',
        'metadata' => ['url' => 'https://idp.example.test/ä'],
        'created_at' => Carbon::parse('2026-11-01 00:00:00', 'UTC'),
        'updated_at' => Carbon::parse('2026-11-02 00:00:00', 'UTC'),
    ])->save();

    $export = app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid());

    expect($export['user_identities'])->toBe([
        'basis' => 'observed',
        'rows' => [[
            'public_id' => $identity->public_id,
            'issuer' => 'https://first.example.test',
            'provider_key' => 'default',
            'subject' => 'export-subject',
            'subject_type' => 'public',
            'link_method' => 'auto_link',
            'email_at_link' => 'ada@example.test',
            'email_verified_at_link' => true,
            'preferred_username_at_link' => 'ada',
            'name_at_link' => 'Ada Lovelace',
            'last_login_at' => '2026-11-30T12:00:00Z',
            'last_auth_time_at' => '2026-11-30T11:59:58Z',
            'last_acr' => 'urn:example:loa:mfa',
            'last_amr' => '["pwd","otp"]',
            'last_id_token_alg' => 'RS256',
            'metadata' => '{"url":"https://idp.example.test/ä"}',
            'created_at' => '2026-11-01T00:00:00Z',
            'updated_at' => '2026-11-02T00:00:00Z',
        ]],
    ]);
});

it('exports the logout revocations that name the person, in insertion order, and no subject-less one', function (): void {
    $user = localUser();
    $first = linkIdentity($user, 'export-subject', 'https://first.example.test');
    linkIdentity($user, 'second-subject', 'https://second.example.test');
    $other = linkIdentity(localUser('other@example.test'), 'other-subject', $first->issuer);
    $revoker = app(SessionRevocationService::class);
    $revoker->revoke(new LogoutTokenData('https://second.example.test', 'second-subject', null, 'second-token'));
    $revoker->revoke(new LogoutTokenData($first->issuer, 'export-subject', 'shared-sid', 'first-token'));
    $revoker->revoke(new LogoutTokenData($first->issuer, null, 'shared-sid', null, channel: 'frontchannel'));
    $revoker->revoke(new LogoutTokenData($first->issuer, $other->subject, 'other-sid', 'other-token'));
    $revoker->revoke(new LogoutTokenData($first->issuer, null, 'unattributed-sid', null, channel: 'frontchannel'));
    OidcLogoutRevocation::query()->where('jti', 'first-token')->update(['metadata' => json_encode(['note' => 'é/x'])]);

    $rows = app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid())['oidc_logout_revocations'];
    $firstRow = OidcLogoutRevocation::query()->where('jti', 'first-token')->sole();

    expect($rows['basis'])->toBe('observed')
        ->and(array_column($rows['rows'], 'jti'))->toBe(['second-token', 'first-token'])
        ->and(array_column($rows['rows'], 'sid'))->toBe([null, 'shared-sid'])
        ->and(array_column($rows['rows'], 'channel'))->toBe(['backchannel', 'backchannel'])
        ->and($rows['rows'][1])->toBe([
            'issuer' => $first->issuer,
            'channel' => 'backchannel',
            'sub' => 'export-subject',
            'sid' => 'shared-sid',
            'jti' => 'first-token',
            'received_at' => $firstRow->received_at->toIso8601ZuluString(),
            'expires_at' => $firstRow->expires_at->toIso8601ZuluString(),
            'metadata' => '{"note":"é/x"}',
            'created_at' => $firstRow->created_at?->toIso8601ZuluString(),
        ])
        ->and($rows['rows'][0]['metadata'])->toBeNull();
});

it('finds an ownerless identity by public id, never one another user owns', function (): void {
    $ownerless = UserIdentity::query()->create(['issuer' => 'https://idp.example.com/realms/test', 'subject' => 'ownerless']);
    $othersIdentity = linkIdentity(localUser('other@example.test'), 'owned-by-another-user');
    $user = localUser();
    linkIdentity($user, 'mine');

    $export = app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid(), [$ownerless->public_id, $othersIdentity->public_id]);

    expect(array_column($export['user_identities']['rows'], 'subject'))->toBe(['ownerless', 'mine']);
});

it('refuses the keys the eraser refuses', function (string $userId, string $userPublicId, array $publicIds, string $message): void {
    expect(fn () => app(OidcExporter::class)->export($userId, $userPublicId, $publicIds))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'textual user key' => ['1 OR 1=1', '00000000-0000-4000-8000-000000000000', [], 'The OIDC user key must be a decimal integer.'],
    'padded user key' => ['01', '00000000-0000-4000-8000-000000000000', [], 'The OIDC user key must be a decimal integer.'],
    'user public id' => ['1', 'not-a-uuid', [], 'OIDC erasure public IDs must be UUIDs.'],
    'identity public id' => ['1', '00000000-0000-4000-8000-000000000000', ['not-a-uuid'], 'OIDC erasure public IDs must be UUIDs.'],
]);

it('refuses an organisation scope, because OIDC identities are global', function (): void {
    expect(fn () => app(OidcExporter::class)->export('1', (string) Str::uuid(), [], (string) Str::uuid()))
        ->toThrow(OrganisationScopeUnsupportedException::class, 'OIDC identity export is global.');
});

it('hides query bindings when the database fails', function (): void {
    $identity = linkIdentity(localUser(), 'secret-subject');
    Schema::drop('oidc_logout_revocations');

    try {
        app(OidcExporter::class)->export((string) $identity->user_id, (string) Str::uuid());
        $this->fail('The export did not fail.');
    } catch (RuntimeException $exception) {
        expect($exception::class)->toBe(RuntimeException::class)
            ->and($exception->getMessage())->toBe('OIDC export database operation failed.')
            ->and($exception->getPrevious())->toBeNull();
    }
});

it('hides a driver error that is not a QueryException', function (): void {
    $identity = linkIdentity(localUser(), 'secret-subject');
    DB::connection()->beforeExecuting(function (string $statement, array $bindings): void {
        throw new PDOException('Driver failure for '.implode(',', $bindings));
    });

    try {
        app(OidcExporter::class)->export((string) $identity->user_id, (string) Str::uuid());
        $this->fail('The export did not fail.');
    } catch (RuntimeException $exception) {
        expect($exception->getMessage())->toBe('OIDC export database operation failed.')
            ->and($exception->getPrevious())->toBeNull();
    }
});

it('leaves out identities of other users', function (): void {
    $user = localUser();
    linkIdentity(localUser('other@example.test'), 'other-subject');

    expect(app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid())['user_identities']['rows'])->toBe([]);
});

it('never exports a contested SID-only revocation, also after the competing subject is erased', function (): void {
    $user = localUser();
    $identity = linkIdentity($user, 'mine', 'https://first.example.test');
    $competitor = localUser('someone-else@example.test');
    linkIdentity($competitor, 'someone-else', $identity->issuer);
    $revoker = app(SessionRevocationService::class);
    $revoker->revoke(new LogoutTokenData($identity->issuer, 'mine', 'contested-sid', 'mine-token'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, 'someone-else', 'contested-sid', 'other-token'));
    $revoker->revoke(new LogoutTokenData($identity->issuer, null, 'contested-sid', 'sid-only-token'));
    $exporter = app(OidcExporter::class);

    $before = $exporter->export((string) $user->id, (string) Str::uuid())['oidc_logout_revocations']['rows'];
    app(OidcEraser::class)->erase((string) $competitor->id, (string) Str::uuid(), OidcEraser::ANONYMISE);
    $after = $exporter->export((string) $user->id, (string) Str::uuid())['oidc_logout_revocations']['rows'];

    expect(array_column($before, 'jti'))->toBe(['mine-token'])
        ->and(array_column($after, 'jti'))->toBe(['mine-token']);
});

it('returns empty stores for a person with no OIDC data', function (): void {
    expect(UserIdentity::query()->count())->toBe(0)
        ->and(app(OidcExporter::class)->export('1', (string) Str::uuid()))->toBe([
            'user_identities' => ['basis' => 'observed', 'rows' => []],
            'oidc_logout_revocations' => ['basis' => 'observed', 'rows' => []],
        ]);
});

it('exports the same rows in the same order across page boundaries, and no query reads the whole set', function (): void {
    $pageSize = pageSizeOf(OidcExporter::class, 'PAGE_SIZE');
    $issuer = 'https://paged.example.test';
    $user = localUser();

    // One identity per issuer: the schema allows one link per user, issuer and provider.
    foreach (range(1, $pageSize + 1) as $index) {
        linkIdentity($user, "paged-subject-{$index}", $index === 1 ? $issuer : "https://paged-{$index}.example.test");
    }

    $unownedIdentity = UserIdentity::query()->create(['issuer' => $issuer, 'subject' => 'unowned-subject']);
    $foreignIdentity = linkIdentity(localUser('other-paged@example.test'), 'foreign-subject', $issuer);
    $publicIds = [$unownedIdentity->public_id, $foreignIdentity->public_id];
    $now = Carbon::now('UTC');
    $revocations = [];

    // Two identities' rows alternate, so their pages must merge back into one id order.
    foreach (range(1, $pageSize + 1) as $index) {
        foreach (['paged-subject-1', 'unowned-subject', 'foreign-subject'] as $subject) {
            $revocations[] = ['issuer' => $issuer, 'sub' => $subject, 'sid' => null, 'jti' => "{$subject}-{$index}", 'received_at' => $now, 'expires_at' => $now, 'created_at' => $now, 'updated_at' => $now];
        }
    }

    foreach (array_chunk($revocations, 200) as $revocationChunk) {
        DB::table('oidc_logout_revocations')->insert($revocationChunk);
    }

    // The previous single reads, as the reference.
    $expectedIdentities = UserIdentity::query()->where('user_id', $user->id)->orWhere(fn ($query) => $query->whereIn('public_id', $publicIds)->whereNull('user_id'))->orderBy('id')->get();
    $expectedJtis = OidcLogoutRevocation::query()->orderBy('id')->get()
        ->filter(fn (OidcLogoutRevocation $revocation): bool => $expectedIdentities->contains(fn (UserIdentity $identity): bool => $identity->issuer === $revocation->issuer && $identity->subject === $revocation->sub))
        ->pluck('jti')->all();
    $export = null;
    $unboundedReads = unboundedReadsOf(['user_identities', 'oidc_logout_revocations'], function () use ($user, $publicIds, &$export): void {
        $export = app(OidcExporter::class)->export((string) $user->id, (string) Str::uuid(), $publicIds);
    });

    expect($unboundedReads)->toBe([])
        ->and(array_column($export['user_identities']['rows'], 'public_id'))->toBe($expectedIdentities->pluck('public_id')->all())
        ->and(count($export['user_identities']['rows']))->toBe($pageSize + 2)
        ->and(array_column($export['oidc_logout_revocations']['rows'], 'jti'))->toBe($expectedJtis)
        ->and(count($expectedJtis))->toBe(2 * ($pageSize + 1));
});

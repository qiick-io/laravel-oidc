<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;

/*
 * M1 / M3: enriched user_identities create migration and HasUuids public_id.
 * CI runs this file on SQLite, MySQL, MariaDB and PostgreSQL through DB_CONNECTION.
 */

it('creates every enriched user_identities column', function (): void {
    $columns = Schema::getColumnListing('user_identities');

    expect($columns)->toContain(
        'id',
        'public_id',
        'user_id',
        'issuer',
        'subject',
        'subject_type',
        'provider_key',
        'link_method',
        'email_at_link',
        'email_verified_at_link',
        'preferred_username_at_link',
        'name_at_link',
        'last_login_at',
        'last_auth_time_at',
        'last_acr',
        'last_amr',
        'last_id_token_alg',
        'schema_version',
        'metadata',
        'created_at',
        'updated_at',
    );
});

it('assigns a UUID v7 public_id and defaults schema_version to 1 on create', function (): void {
    $identity = linkIdentity(localUser())->refresh();

    expect($identity->public_id)->not->toBeEmpty()
        ->and(Str::isUuid($identity->public_id))->toBeTrue()
        ->and(Str::isUuid($identity->public_id, 7))->toBeTrue()
        ->and($identity->schema_version)->toBe(1)
        ->and($identity->subject_type)->toBeNull()
        ->and($identity->provider_key)->toBe('default');
});

it('stores long signing algorithm names without truncation', function (): void {
    $algorithmName = 'SLH-DSA-SHAKE-256f';
    $identity = linkIdentity(localUser());
    $identity->update(['last_id_token_alg' => $algorithmName]);

    expect($identity->refresh()->last_id_token_alg)->toBe($algorithmName);
});

it('preserves the instant of an offset date or numeric timestamp when saving identity dates', function (string $value): void {
    $previousTimezone = date_default_timezone_get();
    date_default_timezone_set('Europe/Rome');

    try {
        $identity = linkIdentity(localUser());
        $identity->update(['last_login_at' => $value]);

        $identity->refresh();
        expect($identity->getRawOriginal('last_login_at'))->toBe('2026-12-06 14:00:00')
            ->and($identity->last_login_at?->toIso8601String())->toBe('2026-12-06T14:00:00+00:00');
    } finally {
        date_default_timezone_set($previousTimezone);
    }
})->with([
    'offset' => '2026-12-06T19:30:00+05:30',
    'numeric string' => (string) strtotime('2026-12-06T14:00:00Z'),
]);

it('casts link snapshots, last login auth metadata and timestamps', function (): void {
    $identity = linkIdentity(localUser());
    $identity->forceFill([
        'email_verified_at_link' => true,
        'preferred_username_at_link' => 'ada',
        'name_at_link' => 'Ada Lovelace',
        'last_login_at' => '2026-11-22 12:00:00',
        'last_auth_time_at' => '2026-11-22 11:59:00',
        'last_acr' => 'urn:mace:incommon:iap:silver',
        'last_amr' => ['pwd', 'mfa'],
        'last_id_token_alg' => 'RS256',
        'metadata' => ['source' => 'test'],
    ])->save();

    $identity->refresh();

    expect($identity->email_verified_at_link)->toBeTrue()
        ->and($identity->preferred_username_at_link)->toBe('ada')
        ->and($identity->name_at_link)->toBe('Ada Lovelace')
        ->and($identity->last_login_at)->toBeInstanceOf(CarbonImmutable::class)
        ->and($identity->last_auth_time_at)->toBeInstanceOf(CarbonImmutable::class)
        ->and($identity->last_acr)->toBe('urn:mace:incommon:iap:silver')
        ->and($identity->last_amr)->toBe(['pwd', 'mfa'])
        ->and($identity->last_id_token_alg)->toBe('RS256')
        ->and($identity->metadata)->toBe(['source' => 'test']);
});

it('refuses a second row with the same public_id', function (): void {
    $first = linkIdentity(localUser('first@example.com'));
    $secondUser = localUser('second@example.com');

    expect(fn () => UserIdentity::query()->create([
        'public_id' => $first->public_id,
        'user_id' => $secondUser->id,
        'issuer' => 'https://idp.example.com/realms/other',
        'subject' => 'other-subject',
    ]))->toThrow(QueryException::class);
});

it('refuses a second identity of the same issuer for one user', function (): void {
    $user = localUser();
    linkIdentity($user, 'subject-1');

    expect(fn () => linkIdentity($user, 'subject-2'))->toThrow(UniqueConstraintViolationException::class);
});

it('keeps one identity per user, issuer and provider key', function (): void {
    $user = localUser();
    linkIdentity($user, 'subject-1');
    // A second client registration at the same issuer, with its pairwise subject.
    $secondRegistration = UserIdentity::query()->create([
        'user_id' => $user->id,
        'issuer' => 'https://idp.example.com/realms/test',
        'provider_key' => 'second-client',
        'subject' => 'pairwise-subject-1',
    ]);

    expect($secondRegistration->exists)->toBeTrue()
        ->and(fn () => UserIdentity::query()->create([
            'user_id' => $user->id,
            'issuer' => 'https://idp.example.com/realms/test',
            'provider_key' => 'second-client',
            'subject' => 'pairwise-subject-2',
        ]))->toThrow(UniqueConstraintViolationException::class);
});

it('gives one issuer and subject exactly one owner, whatever the provider key', function (string $providerKey): void {
    linkIdentity(localUser(), 'subject-1');

    expect(fn () => UserIdentity::query()->create([
        'user_id' => localUser('other@example.com')->id,
        'issuer' => 'https://idp.example.com/realms/test',
        'provider_key' => $providerKey,
        'subject' => 'subject-1',
    ]))->toThrow(UniqueConstraintViolationException::class);
})->with(['the default key' => 'default', 'another key' => 'second-client']);

it('never stores an identity or a revocation without created_at and updated_at', function (): void {
    expect(fn () => UserIdentity::query()->insert([
        'public_id' => (string) Str::uuid(),
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'subject-1',
    ]))->toThrow(QueryException::class)
        ->and(fn () => OidcLogoutRevocation::query()->insert([
            'issuer' => 'https://idp.example.com', 'sub' => 'sub', 'received_at' => now(), 'expires_at' => now(),
        ]))->toThrow(QueryException::class);
});

it('never stores an identity without a provider key', function (): void {
    expect(fn () => UserIdentity::query()->create([
        'user_id' => localUser()->id,
        'issuer' => 'https://idp.example.com/realms/test',
        'subject' => 'subject-1',
        'provider_key' => null,
    ]))->toThrow(QueryException::class);
});

/*
 * Pre-RC freeze decision 4: case-exact identifiers use a NO PAD binary
 * collation, so neither case nor a trailing space folds two of them into one
 * on any engine. CI runs this on SQLite, MySQL, MariaDB and PostgreSQL.
 */
it('stores identifiers that differ only by a trailing space as distinct rows', function (): void {
    linkIdentity(localUser('first@example.com'), 'AbcSubject');
    linkIdentity(localUser('second@example.com'), 'AbcSubject ');
    OidcLogoutRevocation::query()->insert([
        ['issuer' => 'https://idp.example.com', 'sid' => 'sid', 'sub' => 'sub', 'jti' => 'jti', 'channel' => 'backchannel', 'received_at' => now(), 'expires_at' => now(), 'created_at' => now(), 'updated_at' => now()],
        ['issuer' => 'https://idp.example.com', 'sid' => 'sid ', 'sub' => 'sub ', 'jti' => 'jti ', 'channel' => 'backchannel', 'received_at' => now(), 'expires_at' => now(), 'created_at' => now(), 'updated_at' => now()],
    ]);

    expect(UserIdentity::query()->where('subject', 'AbcSubject')->count())->toBe(1)
        ->and(UserIdentity::query()->where('subject', 'AbcSubject ')->count())->toBe(1)
        ->and(OidcLogoutRevocation::query()->where('jti', 'jti')->count())->toBe(1)
        ->and(OidcLogoutRevocation::query()->where('sid', 'sid')->count())->toBe(1)
        ->and(OidcLogoutRevocation::query()->where('sub', 'sub')->count())->toBe(1);
});

it('gives every case-exact identifier the engine\'s NO PAD binary collation', function (): void {
    $connection = Schema::getConnection();
    $expectedCollation = match (true) {
        $connection instanceof MySqlConnection => $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
        default => null,
    };
    $caseExactColumns = ['user_identities' => ['issuer', 'subject', 'provider_key'], 'oidc_logout_revocations' => ['issuer', 'sid', 'sub', 'jti']];

    expect(UserIdentity::caseExactCollation($connection))->toBe($expectedCollation);

    foreach ($caseExactColumns as $table => $columnNames) {
        $collations = collect(Schema::getColumns($table))
            ->whereIn('name', $columnNames)
            ->mapWithKeys(fn (array $column): array => [$column['name'] => $column['collation']]);

        expect($collations->keys()->sort()->values()->all())->toBe(collect($columnNames)->sort()->values()->all());

        if ($expectedCollation !== null) {
            expect($collations->unique()->all())->toBe([$columnNames[0] => $expectedCollation]);
        }
    }
});

/*
 * Pre-RC freeze decision 5: MySQL TIMESTAMP ends on 2038-01-19, so no package
 * column uses it. The source check holds on every engine; the catalogue check
 * proves it on the MySQL family, where DATETIME and TIMESTAMP differ.
 */
it('declares no TIMESTAMP column', function (): void {
    foreach (glob(dirname(__DIR__, 2).'/database/migrations/*.php') ?: [] as $migrationPath) {
        expect(file_get_contents($migrationPath))->not->toMatch('/->(timestamps?|timestampTz|timestampsTz|softDeletes|softDeletesTz|nullableTimestamps)\(/');
    }

    foreach (['user_identities', 'oidc_logout_revocations'] as $table) {
        $dateColumnTypes = collect(Schema::getColumns($table))
            ->filter(fn (array $column): bool => str_contains((string) $column['type_name'], 'time') || str_contains((string) $column['type_name'], 'date'))
            ->pluck('type_name', 'name');

        expect($dateColumnTypes)->not->toBeEmpty();

        if (Schema::getConnection() instanceof MySqlConnection) {
            expect($dateColumnTypes->unique()->values()->all())->toBe(['datetime']);
        }
    }
});

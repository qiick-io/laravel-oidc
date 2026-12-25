<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Services\OidcSchemaService;

it('passes the deploy check after a fresh migration without writing the environment file', function (): void {
    fakeProvider();

    $this->artisan('oidc:check')->assertSuccessful();

    expect(app()->environmentFilePath())->not->toBeFile();
});

it('reports a removed key that the app sets after the boot', function (): void {
    Config::set('oidc.remember', true);

    $this->artisan('oidc:check')
        ->expectsOutputToContain('oidc.remember was removed')
        ->assertFailed();
});

it('rejects a MariaDB JSON column replaced with unchecked longtext', function (): void {
    fakeProvider();

    Schema::table('user_identities', static function (Blueprint $table): void {
        $table->dropColumn('last_amr');
    });

    try {
        Schema::table('user_identities', static function (Blueprint $table): void {
            $table->longText('last_amr')->nullable()->collation('utf8mb4_bin');
        });

        $this->artisan('oidc:check')
            ->expectsOutputToContain('Column [user_identities.last_amr] must use json; found longtext.')
            ->assertFailed()->run();
    } finally {
        Schema::table('user_identities', static function (Blueprint $table): void {
            $table->dropColumn('last_amr');
        });
        Schema::table('user_identities', static function (Blueprint $table): void {
            $table->json('last_amr')->nullable();
        });
    }
})->skip(fn (): bool => getenv('DB_CONNECTION') !== 'mariadb', 'MariaDB stores JSON as longtext.');

it('checks MariaDB JSON using the selected write connection metadata', function (string $driver, string $type, ?array $checkedColumns, array $expectedProblems): void {
    $connection = Mockery::mock(Connection::class);
    $connection->allows('getDriverName')->andReturn($driver);
    $connection->allows('getTablePrefix')->andReturn('app_');

    if ($checkedColumns === null) {
        $connection->shouldNotReceive('selectFromWriteConnection');
    } else {
        $connection->expects('selectFromWriteConnection')
            ->with(Mockery::type('string'), ['app_user_identities'])
            ->andReturn($checkedColumns);
    }

    $schema = Mockery::mock(Builder::class);
    $schema->allows('getConnection')->andReturn($connection);
    $schema->allows('getColumns')->with('user_identities')->andReturn([
        ['name' => 'last_amr', 'type' => $type, 'nullable' => true, 'collation' => 'utf8mb4_bin'],
    ]);
    $schema->allows('getColumns')->with('oidc_logout_revocations')->andReturn([]);
    $schema->allows('getIndexes')->with('user_identities')->andReturn([]);
    $schema->allows('getForeignKeys')->with('user_identities')->andReturn([]);

    $problems = (new OidcSchemaService)->problems($schema, isEnabled: true);

    expect(array_values(array_filter($problems, fn (string $problem): bool => str_contains($problem, '[user_identities.last_amr]'))))
        ->toBe($expectedProblems);
})->with([
    'legacy MariaDB JSON' => ['mariadb', 'longtext', [(object) ['column_name' => 'last_amr'], (object) ['column_name' => 'added_after_first_inspection']], []],
    'legacy MariaDB plain longtext' => ['mariadb', 'longtext', [], ['Column [user_identities.last_amr] must use json; found longtext.']],
    'current MariaDB JSON' => ['mariadb', 'json', null, []],
    'non-MariaDB longtext' => ['sqlite', 'longtext', null, ['Column [user_identities.last_amr] must use json; found longtext.']],
]);

it('rejects both live tables from beta.9', function (): void {
    fakeProvider();

    foreach (glob(__DIR__.'/../Fixtures/Schema/*.php') ?: [] as $fixture) {
        $migration = require $fixture;
        $migration->down();
        $migration->up();
    }

    try {
        $check = $this->artisan('oidc:check')
            ->expectsOutputToContain('Column [user_identities.schema_version] is missing')
            ->expectsOutputToContain('Column [user_identities.last_id_token_alg] must use text')
            ->expectsOutputToContain('Column [user_identities.provider_key] must be NOT NULL')
            ->expectsOutputToContain('Missing unique on [user_identities (user_id, issuer, provider_key)]')
            ->expectsOutputToContain('Obsolete unique key on [user_identities (user_id, issuer)]')
            ->expectsOutputToContain('Column [oidc_logout_revocations.created_at] must be NOT NULL')
            ->expectsOutputToContain('UPGRADING.md (Upgrading from a beta)');

        if (Schema::getConnection()->getDriverName() !== 'sqlite') {
            $check->expectsOutputToContain('Column [oidc_logout_revocations.replay_key] must use varchar(255)');
        }

        $check->assertFailed()->run();
    } finally {
        // Restore the migration fixture for subsequent tests on persistent engines.
        foreach (glob(__DIR__.'/../../database/migrations/*.php') ?: [] as $fixture) {
            $migration = require $fixture;
            $migration->down();
            $migration->up();
        }
    }
});

it('reports a missing table and refuses an entirely unmigrated enabled installation', function (): void {
    config(['database.connections.oidc-check' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    config(['database.default' => 'oidc-check']);
    Config::set('oidc.enabled', true);

    $this->artisan('oidc:check')
        ->expectsOutputToContain('Table [user_identities] is missing')
        ->expectsOutputToContain('Table [oidc_logout_revocations] is missing')
        ->assertFailed();

    Config::set('oidc.enabled', false);

    $this->artisan('oidc:check')
        ->expectsOutput('OIDC is disabled.')
        ->assertSuccessful();
});

it('names the drift when a beta table is missing its foreign key and has the wrong column types', function (): void {
    config(['database.connections.oidc-check' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    config(['database.default' => 'oidc-check']);
    Schema::connection('oidc-check')->create('user_identities', static function (Blueprint $table): void {
        $table->string('id')->primary();
        $table->text('user_id');
        $table->string('issuer')->collation('nocase');
    });

    $this->artisan('oidc:check')
        ->expectsOutputToContain('Column [user_identities.id] must use bigint unsigned')
        ->expectsOutputToContain('Column [user_identities.issuer] must use a case-exact collation')
        ->expectsOutputToContain('Foreign key [user_identities.user_id] must reference [users.id] with ON DELETE cascade')
        ->assertFailed();
})->group('schema-validation');

it('reports the table when the database cannot be reached', function (): void {
    config(['database.connections.oidc-check' => ['driver' => 'sqlite', 'database' => __DIR__.'/missing-check.sqlite']]);
    config(['database.default' => 'oidc-check']);

    $this->artisan('oidc:check')
        ->expectsOutputToContain('Unable to inspect table [user_identities] on the write connection')
        ->assertFailed();
});

it('matches foreign keys against the configured host table with its connection prefix', function (): void {
    config([
        'database.connections.oidc-check' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => 'app_'],
        'database.default' => 'oidc-check',
        'oidc.users.table' => 'accounts',
    ]);

    $schema = Schema::connection('oidc-check');
    $schema->create('accounts', static function (Blueprint $table): void {
        $table->id();
    });
    Schema::swap($schema);

    foreach (glob(__DIR__.'/../../database/migrations/*.php') ?: [] as $fixture) {
        $migration = require $fixture;
        $migration->up();
    }

    $this->artisan('oidc:check')->assertSuccessful();
});

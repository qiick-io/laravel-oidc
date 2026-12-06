<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Schema;

it('passes the deploy check after a fresh migration without writing the environment file', function (): void {
    fakeProvider();

    $this->artisan('oidc:check')->assertSuccessful();

    expect(app()->environmentFilePath())->not->toBeFile();
});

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
});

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

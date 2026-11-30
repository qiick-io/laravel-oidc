<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Models\UserIdentity;

/*
 * One row per SSO identity linked to a local user. The identity key is the
 * triple (issuer, provider_key, subject), never the email, so several IdPs and
 * an IdP change are possible. Issuer and subject are at most 255 characters
 * (OIDC Core 2 for `sub`).
 *
 * The identity key compares byte for byte: an OIDC `sub` is an opaque,
 * case-sensitive string (OIDC Core 2), and so is the path of an issuer URL.
 * The usual collations of the MySQL family (Laravel's default
 * utf8mb4_unicode_ci, the servers' utf8mb4_0900_ai_ci and utf8mb4_general_ci)
 * compare both case-insensitively, and utf8mb4_bin is PAD SPACE (`sub ` equals
 * `sub`). On MySQL and MariaDB both columns therefore use the NO PAD binary
 * collation, which each engine names differently: utf8mb4_0900_bin on MySQL,
 * utf8mb4_nopad_bin on MariaDB. IdTokenValidatorService and
 * BackChannelLogoutService still refuse an untrimmed `sub` on every database.
 *
 * A collation, not a binary column type: VARBINARY would become `bytea` on
 * PostgreSQL, which PDO returns as a stream instead of a string. PostgreSQL
 * and SQLite already compare text byte for byte, so they keep the default.
 *
 * `provider_key` names the client registration at the issuer. It is never
 * NULL ('default' for the one configured provider), so the unique keys that
 * include it are enforced on every engine: with several client registrations
 * at one issuer (multi-provider, #137), an IdP that issues pairwise subjects
 * per client gives one person two subjects, and each link stays unique per
 * (issuer, provider_key). `user_id` is NULL only on anonymised rows, whose
 * issuer is the 'erased' sentinel and whose subject is a fresh UUID.
 *
 * Every date column is DATETIME, never MySQL TIMESTAMP: TIMESTAMP ends on
 * 2038-01-19, and this table outlives that (pre-RC freeze decision 5). The
 * package writes them in UTC.
 *
 * Every schema change before 1.0.0 edits this create migration (knowledge
 * decision 2026-11-22-package-migrations-before-stable); a beta install
 * recreates the table (UPGRADING.md).
 */
return new class extends Migration
{
    public function up(): void
    {
        $usersTable = config('oidc.users.table', 'users');
        $caseExactCollation = UserIdentity::caseExactCollation(Schema::getConnection());

        Schema::create('user_identities', function (Blueprint $table) use ($usersTable, $caseExactCollation): void {
            $table->id();
            $table->uuid('public_id')->unique();
            $table->foreignId('user_id')->nullable()->constrained(is_string($usersTable) ? $usersTable : 'users')->cascadeOnDelete();
            $table->string('issuer')->collation($caseExactCollation);
            $table->string('subject')->collation($caseExactCollation);
            $table->string('subject_type', 16)->nullable();
            $table->string('provider_key', 64)->default(UserIdentity::DEFAULT_PROVIDER_KEY);
            $table->string('link_method', 32)->nullable();
            $table->string('email_at_link')->nullable();
            $table->boolean('email_verified_at_link')->nullable();
            $table->string('preferred_username_at_link')->nullable();
            $table->string('name_at_link')->nullable();
            $table->dateTime('last_login_at')->nullable();
            $table->dateTime('last_auth_time_at')->nullable();
            $table->string('last_acr')->nullable();
            $table->json('last_amr')->nullable();
            $table->string('last_id_token_alg', 16)->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            $table->json('metadata')->nullable();
            $table->datetimes();

            $table->unique(['issuer', 'provider_key', 'subject']);
            // One identity per user, issuer and provider: the auto-link guard in
            // UserLinkingService checks it first, this key closes the race
            // between that check and the insert.
            $table->unique(['user_id', 'issuer', 'provider_key']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('user_identities');
    }
};

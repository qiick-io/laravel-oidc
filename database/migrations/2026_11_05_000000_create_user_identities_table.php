<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Data\ClaimStorageLimitsData;
use Qiick\Oidc\Models\UserIdentity;

/*
 * One row per SSO identity linked to a local user. The identity key is the
 * pair (issuer, subject), never the email, so several IdPs and an IdP change
 * are possible. Issuer and subject are at most 255 characters (OIDC Core 2 for
 * `sub`).
 *
 * The identity key compares byte for byte: an OIDC `sub` is an opaque,
 * case-sensitive string (OIDC Core 2), and so is the path of an issuer URL.
 * The usual collations of the MySQL family (Laravel's default
 * utf8mb4_unicode_ci, the servers' utf8mb4_0900_ai_ci and utf8mb4_general_ci)
 * compare both case-insensitively, and utf8mb4_bin is PAD SPACE (`sub ` equals
 * `sub`). On MySQL and MariaDB these columns and `provider_key` therefore use the NO PAD binary
 * collation, which each engine names differently: utf8mb4_0900_bin on MySQL,
 * utf8mb4_nopad_bin on MariaDB. IdTokenValidatorService and
 * BackChannelLogoutService still refuse an untrimmed `sub` on every database.
 *
 * A collation, not a binary column type: VARBINARY would become `bytea` on
 * PostgreSQL, which PDO returns as a stream instead of a string. PostgreSQL
 * and SQLite already compare text byte for byte, so they keep the default.
 *
 * `provider_key` names the client registration at the issuer (MySQL 8.0.17
 * or newer for utf8mb4_0900_bin). It is never NULL ('default' for the one
 * configured provider), so the unique key that includes it is enforced on
 * every engine: (user_id, issuer, provider_key) lets the multi-provider
 * registry (#137) link one person through two client registrations at one
 * issuer, whose pairwise subjects differ. (issuer, subject) stays unique on
 * its own: one (issuer, subject) has exactly one owner, because login,
 * remember-token rotation, logout revocations, erasure and export all look an
 * identity up by that pair, and the revocations carry no provider key. #137
 * relaxes it together with provider-scoped lookups. `user_id` is NULL only on
 * anonymised rows, whose issuer is the 'erased' sentinel and whose subject is
 * a fresh UUID.
 *
 * Every date column is DATETIME, never MySQL TIMESTAMP: TIMESTAMP ends on
 * 2038-01-19, and this table outlives that. The package writes them in UTC;
 * created_at and updated_at are never NULL.
 *
 * Every schema change before the first 1.0.0 release candidate edits this
 * create migration (docs/decisions/2026-11-30-migration-freeze-starts-at-1-0-rc.md);
 * a beta install recreates the table (UPGRADING.md).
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
            $table->string('provider_key', 64)->default(UserIdentity::DEFAULT_PROVIDER_KEY)->collation($caseExactCollation);
            $table->string('link_method', 32)->nullable();
            $table->string('email_at_link')->nullable();
            $table->boolean('email_verified_at_link')->nullable();
            $table->text('preferred_username_at_link')->nullable();
            $table->text('name_at_link')->nullable();
            $table->dateTime('last_login_at')->nullable();
            $table->dateTime('last_auth_time_at')->nullable();
            $table->string('last_acr', ClaimStorageLimitsData::AUTHENTICATION_CONTEXT)->nullable();
            $table->json('last_amr')->nullable();
            $table->text('last_id_token_alg')->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            $table->json('metadata')->nullable();
            $table->dateTime('created_at');
            $table->dateTime('updated_at');

            $table->unique(['issuer', 'subject']);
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

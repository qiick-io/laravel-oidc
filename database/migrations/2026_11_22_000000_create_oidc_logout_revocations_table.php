<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Models\UserIdentity;

/*
 * Durable store for validated OIDC logout revocations (standards review M10).
 * The cache is only an accelerator: a miss never means "not revoked", and a
 * failed table read fails closed (session treated as revoked).
 *
 * `issuer`, `sid`, `sub` and `jti` compare byte for byte with no trailing
 * space padding on every engine: the NO PAD binary collation on MySQL/MariaDB
 * (UserIdentity::caseExactCollation()), matching user_identities. Unique
 * (issuer, jti) is the BCL §2.6 replay check; several NULL jti rows are
 * allowed (front-channel).
 *
 * Every date column is DATETIME, never MySQL TIMESTAMP, which ends on
 * 2038-01-19 (pre-RC freeze decision 5); expires_at is a future pruning date.
 * The package writes them in UTC; created_at and updated_at are never NULL.
 */
return new class extends Migration
{
    public function up(): void
    {
        $caseExactCollation = UserIdentity::caseExactCollation(Schema::getConnection());

        Schema::create('oidc_logout_revocations', function (Blueprint $table) use ($caseExactCollation): void {
            $table->id();
            $table->string('issuer')->collation($caseExactCollation);
            $table->string('sid')->nullable()->collation($caseExactCollation);
            $table->string('sub')->nullable()->collation($caseExactCollation);
            $table->string('jti')->nullable()->collation($caseExactCollation);
            // The digest survives scrubbing the raw token ID, preserving replay protection.
            // It names its version and digest (`v2:jti:sha256:<hex>`, 78 characters), so the
            // width leaves room for a tagged SHA-512 (142) without a migration (docs/stored-formats.md).
            $table->string('replay_key', 255)->nullable();
            $table->string('channel', 16)->default('backchannel');
            $table->dateTime('received_at');
            $table->dateTime('expires_at');
            $table->json('metadata')->nullable();
            $table->dateTime('created_at');
            $table->dateTime('updated_at');

            $table->index(['issuer', 'sid']);
            $table->index(['issuer', 'sub']);
            $table->unique(['issuer', 'jti']);
            $table->unique(['issuer', 'replay_key']);
            $table->index(['expires_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oidc_logout_revocations');
    }
};

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Models;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\MySqlConnection;
use Illuminate\Support\LazyCollection;
use Qiick\Oidc\Models\Concerns\GuardsIdByDefaultTrait;
use Qiick\Oidc\Models\Concerns\StoresUtcDatesTrait;

/**
 * An SSO identity (issuer, subject) linked to a local user.
 *
 * The bigint `id` stays the primary key so legacy-subject imports keep working.
 * `public_id` is the external UUID v7 (fleet schema).
 *
 * @property int $id
 * @property string $public_id
 * @property int|null $user_id
 * @property string $issuer
 * @property string $subject
 * @property string|null $subject_type
 * @property string $provider_key
 * @property string|null $link_method
 * @property string|null $email_at_link
 * @property bool|null $email_verified_at_link
 * @property string|null $preferred_username_at_link
 * @property string|null $name_at_link
 * @property CarbonImmutable|null $last_login_at
 * @property CarbonImmutable|null $last_auth_time_at
 * @property string|null $last_acr
 * @property list<string>|null $last_amr
 * @property string|null $last_id_token_alg
 * @property int $schema_version
 * @property array<string, mixed>|null $metadata
 * @property CarbonImmutable|null $created_at
 * @property CarbonImmutable|null $updated_at
 * @property-read (Model&Authenticatable)|null $user
 */
class UserIdentity extends Model
{
    use GuardsIdByDefaultTrait;
    use HasUuids;
    use StoresUtcDatesTrait;

    /**
     * The provider key of the one configured OpenID Provider. The multi-provider
     * registry (#137) will name further client registrations at an issuer.
     */
    public const string DEFAULT_PROVIDER_KEY = 'default';

    protected $table = 'user_identities';

    /**
     * A new row starts at schema_version 1 with the default provider key;
     * attributes an app subclass declares are kept.
     *
     * @param  array<string, mixed>  $attributes
     */
    public function __construct(array $attributes = [])
    {
        $this->attributes += ['schema_version' => 1, 'provider_key' => self::DEFAULT_PROVIDER_KEY];

        parent::__construct($attributes);
    }

    /**
     * External id only; the auto-increment `id` stays the primary key.
     *
     * @return list<string>
     */
    public function uniqueIds(): array
    {
        return ['public_id'];
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at_link' => 'boolean',
            'last_login_at' => 'immutable_datetime',
            'last_auth_time_at' => 'immutable_datetime',
            'last_amr' => 'array',
            'schema_version' => 'integer',
            'metadata' => 'array',
            'created_at' => 'immutable_datetime',
            'updated_at' => 'immutable_datetime',
        ];
    }

    /**
     * @return BelongsTo<Model, $this>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(self::userModel(), 'user_id');
    }

    /**
     * The collation of the case-exact identifier columns (issuer, subject,
     * sid, jti) on this connection: NO PAD binary on the MySQL family, so
     * neither case nor trailing spaces fold two identifiers into one. MySQL
     * calls it utf8mb4_0900_bin and MariaDB utf8mb4_nopad_bin; MariaDB is
     * detected from the server, also behind the `mysql` driver. PostgreSQL and
     * SQLite compare text byte for byte already (null: their default).
     */
    public static function caseExactCollation(Connection $connection): ?string
    {
        if (! $connection instanceof MySqlConnection) {
            return null;
        }

        return $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';
    }

    /**
     * The app's user model: `oidc.users.model`, else `auth.providers.users.model`.
     *
     * @return class-string<Model>
     */
    public static function userModel(): string
    {
        $model = config('oidc.users.model') ?? config('auth.providers.users.model');

        if (! is_string($model) || ! is_a($model, Model::class, true) || ! is_a($model, Authenticatable::class, true)) {
            throw new \LogicException('oidc.users.model must be an Eloquent model that implements Authenticatable.');
        }

        return $model;
    }

    /**
     * Reads the host app's users in pages of Laravel's default size, ordered by the
     * model's qualified key, so a scan of a large user table never loads it at once.
     *
     * @internal Not part of the public API (docs/public-api.md); it can change in any release.
     *
     * @template TModel of Model
     *
     * @param  Builder<TModel>  $users
     * @return LazyCollection<int, TModel>
     */
    public static function lazyUsersByKey(Builder $users): LazyCollection
    {
        // The global scopes are applied first and keep their filters.
        $scopedUsers = $users->applyScopes()->withoutGlobalScopes();
        $scopedQuery = $scopedUsers->getQuery();

        // A scope that limits the set decides its membership through its own order: the query
        // stays as it is, bounded by that limit, because key pages would change which rows it selects.
        if ($scopedQuery->limit !== null || $scopedQuery->offset !== null) {
            return $users->cursor();
        }

        $model = $scopedUsers->getModel();

        // Otherwise the scopes' own order goes, because any order ahead of the key makes key pages
        // skip or repeat rows. Qualified: a scope may join another table with a column of the same name.
        return $scopedUsers->reorder()->lazyById(column: $model->getQualifiedKeyName(), alias: $model->getKeyName());
    }
}

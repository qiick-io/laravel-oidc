<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services\Concerns;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\LazyCollection;

/**
 * Reads the host app's users in pages of Laravel's default size, ordered by the
 * model's qualified key, so a scan of a large user table never loads it at once.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
trait PagesUsersByKeyTrait
{
    /**
     * @template TModel of Model
     *
     * @param  Builder<TModel>  $users
     * @return LazyCollection<int, TModel>
     */
    private static function lazyUsersByKey(Builder $users): LazyCollection
    {
        // The global scopes are applied first and keep their filters; their own order goes,
        // because any order ahead of the key makes key pages skip or repeat rows.
        $scopedUsers = $users->applyScopes()->withoutGlobalScopes()->reorder();
        $model = $scopedUsers->getModel();

        // Qualified: a scope may join another table that has a column of the same name.
        return $scopedUsers->lazyById(column: $model->getQualifiedKeyName(), alias: $model->getKeyName());
    }
}

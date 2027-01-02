<?php

declare(strict_types=1);

namespace Qiick\Oidc\Tests\Support;

use Illuminate\Database\Eloquent\Casts\Attribute;

/**
 * Stands in for a collation that matches more than the canonical comparison accepts
 * (accent-insensitive MySQL, for one): a user named "Collation match" passes the LIKE
 * lookup but reads back with another address, as an accented spelling would.
 */
class CollationMatchUser extends User
{
    protected $table = 'users';

    /** @return Attribute<string|null, never> */
    protected function email(): Attribute
    {
        return Attribute::get(fn (?string $email, array $attributes): ?string => ($attributes['name'] ?? null) === 'Collation match' ? 'àda@example.com' : $email);
    }
}

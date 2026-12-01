<?php

declare(strict_types=1);

namespace Qiick\Oidc\Tests\Support;

use Illuminate\Database\Eloquent\SoftDeletes;

/**
 * A host user model that soft-deletes, for the tests proving that SSO never
 * links to or re-provisions over a deleted account.
 */
class SoftDeletingUser extends User
{
    use SoftDeletes;

    protected $table = 'users';
}

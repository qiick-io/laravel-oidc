<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Qiick\Oidc\Contracts\UserProvisioningContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\ClaimStorageLimitsData;
use Qiick\Oidc\Models\UserIdentity;

/**
 * Default JIT provisioning for Laravel's standard `users` table. The name is
 * the `name` claim, else `given_name` + `family_name`, else the email's local
 * part. The password is a random hash nobody knows, so the user can only sign
 * in through SSO until they reset it.
 *
 * Apps with first_name / last_name columns bind their own provisioning and
 * use AuthenticatedIdentityData::personName().
 */
final readonly class EloquentUserProvisioningService implements UserProvisioningContract
{
    public function provision(AuthenticatedIdentityData $identity, string $email): Model&Authenticatable
    {
        $modelClass = UserIdentity::userModel();
        $name = $identity->claim('name');
        $fullName = is_string($name) && trim($name) !== '' ? trim($name) : $identity->personName()?->fullName();
        $displayName = str_replace("\0", '', $fullName ?? Str::before($email, '@'));

        /** @var Model&Authenticatable $user */
        $user = new $modelClass;
        $user->forceFill([
            'name' => mb_substr($displayName, 0, ClaimStorageLimitsData::DEFAULT_USER_NAME, 'UTF-8'),
            'email' => $email,
            // Unusable: SSO users sign in through the IdP, never with this password.
            'password' => Hash::make(Str::password()),
            // Respect an explicit denial even when the host permits JIT without verification.
            'email_verified_at' => in_array($identity->claim('email_verified'), [false, 'false'], true) ? null : Date::now(),
        ])->save();

        return $user;
    }
}

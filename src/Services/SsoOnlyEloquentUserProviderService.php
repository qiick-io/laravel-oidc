<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Eloquent\Model;

/**
 * Laravel's Eloquent user provider with the rule of SSO-only mode: a correct
 * password of a user who may not sign in locally fails like a wrong one.
 *
 * `Auth::validate()` fires no event before it checks the password, so only the
 * provider can make it answer false. The rule applies to a user this provider
 * just looked up by credentials, which is someone signing in. A signed-in user
 * who confirms the current password is not looked up that way and is left alone.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final class SsoOnlyEloquentUserProviderService extends EloquentUserProvider
{
    private ?Authenticatable $userSigningIn = null;

    /**
     * @param  class-string<Authenticatable&Model>  $model
     * @param  Closure(): SsoOnlyModeService  $ssoOnlyMode  resolved at the password check, so building a guard reads no settings
     */
    public function __construct(Hasher $hasher, string $model, private readonly Closure $ssoOnlyMode)
    {
        parent::__construct($hasher, $model);
    }

    /**
     * @param  array<array-key, mixed>  $credentials
     */
    public function retrieveByCredentials(#[\SensitiveParameter] array $credentials): (Authenticatable&Model)|null
    {
        return $this->userSigningIn = parent::retrieveByCredentials($credentials);
    }

    /**
     * @param  array<array-key, mixed>  $credentials
     */
    public function validateCredentials(Authenticatable $user, #[\SensitiveParameter] array $credentials): bool
    {
        // Decided before the password is checked, so an error or a slow policy looks the same in both cases.
        $canSignIn = $user !== $this->userSigningIn || ($this->ssoOnlyMode)()->canUseLocalLogin($user);

        return parent::validateCredentials($user, $credentials) && $canSignIn;
    }
}

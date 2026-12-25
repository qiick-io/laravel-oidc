<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;

/**
 * Stands in for a guard's user provider during one password check in SSO-only
 * mode. A correct password of a user who may not sign in locally then fails
 * like a wrong one: same message, same `Failed` event, same rate limit and same
 * time, because the guard itself takes the failure path. An exception after the
 * check would tell an attacker that the password is right.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class LocalLoginUserProviderService implements UserProvider
{
    /**
     * @param  Closure(): void  $restore  gives the guard its own provider back
     */
    public function __construct(
        private UserProvider $userProvider,
        private SsoOnlyModeService $ssoOnlyMode,
        private Closure $restore,
    ) {}

    /**
     * @param  array<array-key, mixed>  $credentials
     */
    public function validateCredentials(Authenticatable $user, #[\SensitiveParameter] array $credentials): bool
    {
        ($this->restore)();

        // Decided before the password is checked, so an error or a slow policy looks the same in both cases.
        $canUseLocalLogin = $this->ssoOnlyMode->canUseLocalLogin($user);

        return $this->userProvider->validateCredentials($user, $credentials) && $canUseLocalLogin;
    }

    public function retrieveById($identifier): ?Authenticatable
    {
        return $this->userProvider->retrieveById($identifier);
    }

    public function retrieveByToken($identifier, #[\SensitiveParameter] $token): ?Authenticatable
    {
        return $this->userProvider->retrieveByToken($identifier, $token);
    }

    public function updateRememberToken(Authenticatable $user, #[\SensitiveParameter] $token): void
    {
        $this->userProvider->updateRememberToken($user, $token);
    }

    /**
     * @param  array<array-key, mixed>  $credentials
     */
    public function retrieveByCredentials(#[\SensitiveParameter] array $credentials): ?Authenticatable
    {
        return $this->userProvider->retrieveByCredentials($credentials);
    }

    /**
     * @param  array<array-key, mixed>  $credentials
     */
    public function rehashPasswordIfRequired(Authenticatable $user, #[\SensitiveParameter] array $credentials, bool $force = false): void
    {
        $this->userProvider->rehashPasswordIfRequired($user, $credentials, $force);
    }

    /**
     * Provider methods outside the contract, such as EloquentUserProvider::getModel().
     *
     * @param  array<array-key, mixed>  $arguments
     */
    public function __call(string $method, array $arguments): mixed
    {
        return $this->userProvider->{$method}(...$arguments);
    }
}

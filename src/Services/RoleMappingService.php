<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Log;
use Qiick\Oidc\Contracts\RoleSynchronizationContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;

/**
 * Maps the IdP's roles to app roles at every SSO login, so access follows the IdP
 * while local-only roles stay untouched.
 *
 * Guarantees, whatever the IdP sends:
 * - only app roles that appear as values of the map are ever granted or
 *   revoked (the allowlist); local roles outside it are never touched;
 * - `super-admin` and the configured forbidden roles are never granted, even
 *   when mapped, and never revoked, so the break-glass admin stays local;
 * - without a readable claim in the login, nothing changes and a warning is logged.
 *
 * The claim is either a flat list of role names, or (with `organisation`)
 * Signaculum's `orgs` list, matched against the configured immutable organisation ID.
 * Integer claim IDs are converted to strings so they can match string configuration.
 * A login without that organisation in `orgs` revokes the managed roles: the
 * user is no longer a member.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class RoleMappingService
{
    /**
     * @param  array<array-key, list<string>>  $roleMap  IdP role => app roles; PHP stores a numeric role name as an integer key
     * @param  list<string>  $forbiddenRoles
     */
    public function __construct(
        private RoleSynchronizationContract $roleSynchronization,
        private bool $isEnabled,
        private string $claimPath,
        private ?string $organisation,
        private array $roleMap,
        private array $forbiddenRoles,
    ) {}

    /**
     * @return list<string>|null the granted app roles, or null when nothing changed
     */
    public function apply(Model&Authenticatable $user, AuthenticatedIdentityData $identity): ?array
    {
        if (! $this->isEnabled || $this->roleMap === []) {
            return null;
        }

        $identityProviderRoles = $this->identityProviderRoles($identity->claims);

        if ($identityProviderRoles === null) {
            Log::warning('OIDC role mapping found no readable role claim in the login. The assigned roles stay as they are.', [
                'claim' => $this->claimPath,
            ]);

            return null;
        }

        $managedRoles = $this->managedRoles();
        $grantedRoles = [];

        foreach ($identityProviderRoles as $identityProviderRole) {
            foreach ($this->roleMap[$identityProviderRole] ?? [] as $appRole) {
                if (in_array($appRole, $managedRoles, true)) {
                    $grantedRoles[] = $appRole;
                }
            }
        }

        $grantedRoles = array_values(array_unique($grantedRoles));
        $this->roleSynchronization->synchronize($user, $grantedRoles, $managedRoles);

        return $grantedRoles;
    }

    /**
     * @return list<string>
     */
    private function managedRoles(): array
    {
        // super-admin is never granted or revoked by the IdP (break-glass stays local).
        $forbiddenRoles = ['super-admin', ...$this->forbiddenRoles];
        $mappedRoles = array_unique(array_merge(...array_values($this->roleMap)));

        return array_values(array_filter($mappedRoles, fn (string $role): bool => ! in_array($role, $forbiddenRoles, true)));
    }

    /**
     * The IdP role names in the login, or null when the claim is absent or
     * not the expected shape (then local roles stay as they are).
     *
     * @param  array<array-key, mixed>  $claims
     * @return list<string>|null
     */
    private function identityProviderRoles(array $claims): ?array
    {
        $claim = array_key_exists($this->claimPath, $claims) ? $claims[$this->claimPath] : data_get($claims, $this->claimPath);

        if (! is_array($claim)) {
            return null;
        }

        if ($this->organisation === null) {
            $roles = $this->stringList($claim);

            // A nonempty organisation list is malformed for a flat mapping.
            return $roles === [] && $claim !== [] ? null : $roles;
        }

        foreach ($claim as $organisationMembership) {
            if (! is_array($organisationMembership)) {
                continue;
            }

            $organisationId = $organisationMembership['id'] ?? null;
            $organisationId = is_int($organisationId) ? (string) $organisationId : $organisationId;

            if ($organisationId === $this->organisation) {
                return is_array($organisationMembership['roles'] ?? null) ? $this->stringList($organisationMembership['roles']) : [];
            }
        }

        return [];
    }

    /**
     * Role names from a flat list (`["admin","member"]`) or from a map whose
     * keys are the role names (Zitadel's `urn:zitadel:iam:org:project:roles`
     * claim: `{"member":{"<orgId>":"<domain>"}}`). A string value under a
     * string key (`{"display":"admin"}`) is neither, so it is not a role.
     *
     * @param  array<array-key, mixed>  $values
     * @return list<string>
     */
    private function stringList(array $values): array
    {
        $roleNames = [];

        foreach ($values as $key => $value) {
            if (is_int($key) && is_string($value)) {
                $roleNames[] = $value;
            } elseif (is_string($key) && $key !== '' && is_array($value)) {
                $roleNames[] = $key;
            }
        }

        return $roleNames;
    }
}

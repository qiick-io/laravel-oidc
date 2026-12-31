<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Log;
use Qiick\Oidc\Contracts\RoleSynchronizationContract;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Services\RoleMappingService;
use Qiick\Oidc\Services\SpatieRoleSynchronizationService;
use Qiick\Oidc\Testing\FakeIdentityProvider;
use Qiick\Oidc\Tests\Support\RecordingRoleSynchronization;
use Qiick\Oidc\Tests\Support\User;
use Qiick\Oidc\Tests\Support\UserWithRoles;

const EXTERNA_ROLE_MAP = [
    'owner' => ['admin', 'super-admin'],
    'admin' => 'admin',
    'member' => 'editor',
    'billing' => 'billing-viewer',
];

/**
 * @param  array<string, mixed>  $roleConfig
 */
function roleMappedProvider(array $roleConfig = []): FakeIdentityProvider
{
    return fakeProvider(['roles' => [
        'enabled' => true,
        'claim' => 'orgs',
        'organisation' => 'org-1',
        'map' => EXTERNA_ROLE_MAP,
        'forbidden' => [],
        ...$roleConfig,
    ]]);
}

beforeEach(function (): void {
    $this->roleSynchronization = new RecordingRoleSynchronization;
    app()->instance(RoleSynchronizationContract::class, $this->roleSynchronization);
    linkIdentity(localUser());
});

it('maps the roles of the configured organisation and manages only mapped roles', function (): void {
    ssoLogin($this, roleMappedProvider(), ['orgs' => [
        ['id' => 'org-1', 'slug' => 'acme', 'roles' => ['member', 'billing', 'unknown-role', 42]],
        ['id' => 'org-2', 'slug' => 'other', 'roles' => ['owner']],
    ]])->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([[
        'granted' => ['billing-viewer', 'editor'],
        'managed' => ['admin', 'billing-viewer', 'editor'],
    ]]);
});

it('maps an IdP group whose name is a number', function (): void {
    $identityProvider = roleMappedProvider(['claim' => 'groups', 'organisation' => null, 'map' => ['1001' => 'admin', 'member' => 'editor']]);

    // A published config passes the boot check too.
    (new OidcServiceProvider(app()))->boot();
    ssoLogin($this, $identityProvider, ['groups' => ['1001', '1002']])->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([['granted' => ['admin'], 'managed' => ['admin', 'editor']]]);
});

it('matches the organisation by id even when its slug differs', function (): void {
    ssoLogin($this, roleMappedProvider(['organisation' => 'org-1']), ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['admin']]]]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['admin']);
});

it('matches a numeric organisation claim by its exact string representation', function (int|string $organisationId): void {
    ssoLogin($this, roleMappedProvider(['organisation' => '42']), ['orgs' => [
        'malformed membership',
        ['id' => $organisationId, 'roles' => ['member']],
    ]])->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([[
        'granted' => ['editor'],
        'managed' => ['admin', 'billing-viewer', 'editor'],
    ]]);
})->with([
    'integer id' => [42],
    'string id' => ['42'],
]);

it('revokes managed roles for organisation claim ids that do not exactly match', function (mixed $organisationId, string $configuredId): void {
    ssoLogin($this, roleMappedProvider(['organisation' => $configuredId]), ['orgs' => [[
        'id' => $organisationId,
        'roles' => ['member'],
    ]]])->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([[
        'granted' => [],
        'managed' => ['admin', 'billing-viewer', 'editor'],
    ]]);
})->with([
    'another integer' => [43, '42'],
    'zero-padded string' => ['042', '42'],
    'whitespace' => ['42 ', '42'],
    'decimal' => [42.5, '42.5'],
    'boolean' => [true, '1'],
    'null' => [null, '42'],
    'array' => [[42], '42'],
]);

it('revokes managed roles when only another organisation has the configured id as its slug', function (): void {
    $configuredOrganisationId = '0193a5b2-7c3e-7d4f-9a1b-2c3d4e5f6a7b';

    ssoLogin($this, roleMappedProvider(['organisation' => $configuredOrganisationId]), ['orgs' => [[
        'id' => 'org-2',
        'slug' => $configuredOrganisationId,
        'roles' => ['owner'],
    ]]])->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([[
        'granted' => [],
        'managed' => ['admin', 'billing-viewer', 'editor'],
    ]]);
});

it('never grants super-admin, even when the map asks for it', function (): void {
    ssoLogin($this, roleMappedProvider(['map' => ['owner' => 'super-admin', 'admin' => 'admin']]), ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['owner', 'admin']]]]);

    expect($this->roleSynchronization->calls)->toBe([['granted' => ['admin'], 'managed' => ['admin']]]);
});

it('never grants a configured forbidden role', function (): void {
    ssoLogin($this, roleMappedProvider(['forbidden' => ['admin']]), ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['owner', 'member']]]]);

    expect($this->roleSynchronization->calls[0])->toBe(['granted' => ['editor'], 'managed' => ['billing-viewer', 'editor']]);
});

it('never grants a configured break-glass role, which would open SSO-only mode', function (): void {
    $identityProvider = roleMappedProvider();
    Config::set('oidc.break_glass.roles', ['admin']);

    ssoLogin($this, $identityProvider, ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['owner', 'member']]]]);

    expect($this->roleSynchronization->calls[0])->toBe(['granted' => ['editor'], 'managed' => ['billing-viewer', 'editor']]);
});

it('revokes the managed roles when the user left the organisation', function (): void {
    ssoLogin($this, roleMappedProvider(), ['orgs' => [['id' => 'org-2', 'slug' => 'other', 'roles' => ['owner']]]]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe([]);
});

it('keeps the assigned roles and logs one warning without a readable claim', function (array $claims): void {
    Log::spy();

    ssoLogin($this, roleMappedProvider(), $claims)->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([]);
    Log::shouldHaveReceived('warning')->once()->with(
        'OIDC role mapping found no readable role claim in the login. The assigned roles stay as they are.',
        ['claim' => 'orgs'],
    );
})->with([
    'no claim' => [[]],
    'claim not a list' => [['orgs' => 'acme:admin']],
]);

it('leaves local roles alone and logs nothing when role mapping is off', function (array $roleConfig, array $claims): void {
    Log::spy();

    ssoLogin($this, roleMappedProvider($roleConfig), $claims)->assertRedirect('/');

    expect($this->roleSynchronization->calls)->toBe([]);
    Log::shouldNotHaveReceived('warning');
})->with([
    'disabled' => [['enabled' => false], ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['admin']]]]],
    'empty map' => [['map' => []], ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['admin']]]]],
]);

it('reads an exact role claim key before interpreting dots as a path', function (): void {
    ssoLogin($this, roleMappedProvider(['claim' => 'https://app.example.com/roles', 'organisation' => null]), [
        'https://app.example.com/roles' => ['member'],
        'https://app' => ['example' => ['com/roles' => ['owner']]],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['editor']);
});

it('preserves local roles when an organisation claim cannot be read as a flat list', function (): void {
    ssoLogin($this, roleMappedProvider(['organisation' => null]), [
        'orgs' => [['id' => 'org-1', 'roles' => ['member']]],
    ]);

    expect($this->roleSynchronization->calls)->toBe([]);
});

it('reads a flat role claim at a nested path (Keycloak realm roles)', function (): void {
    ssoLogin($this, roleMappedProvider(['claim' => 'realm_access.roles', 'organisation' => null]), [
        'realm_access' => ['roles' => ['admin', 'offline_access']],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['admin']);
});

it('reads role names from a Zitadel-style map claim', function (): void {
    ssoLogin($this, roleMappedProvider([
        'claim' => 'urn:zitadel:iam:org:project:roles',
        'organisation' => null,
    ]), [
        'urn:zitadel:iam:org:project:roles' => [
            'member' => ['201982826478953724' => 'zitadel.localhost'],
            'offline_access' => ['201982826478953724' => 'zitadel.localhost'],
        ],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['editor']);
});

it('synchronizes Spatie-style roles without touching unmanaged ones', function (): void {
    $user = new UserWithRoles;
    $user->roleNames = ['super-admin', 'editor', 'auditor'];

    (new SpatieRoleSynchronizationService)->synchronize($user, ['admin', 'ghost'], ['admin', 'editor', 'ghost']);

    expect($user->roleNames)->toBe(['super-admin', 'auditor', 'admin']);
});

it('grants each app role once, as a list, however many IdP roles map to it', function (): void {
    ssoLogin($this, roleMappedProvider(['map' => ['owner' => 'admin', 'admin' => 'admin', 'member' => 'editor']]), ['orgs' => [
        ['id' => 'org-1', 'slug' => 'acme', 'roles' => ['owner', 'admin', 'member']],
    ]]);

    expect($this->roleSynchronization->calls[0])->toBe(['granted' => ['admin', 'editor'], 'managed' => ['admin', 'editor']]);
});

it('returns the roles it granted', function (): void {
    $user = localUser('mapped@example.com');
    $identity = completeLogin(roleMappedProvider(), ['orgs' => [['id' => 'org-1', 'slug' => 'acme', 'roles' => ['member']]]]);

    expect(app(RoleMappingService::class)->apply($user, $identity))->toBe(['editor']);
});

it('reads only string keys that hold a map as Zitadel role names', function (): void {
    ssoLogin($this, roleMappedProvider(['claim' => 'roles', 'organisation' => null, 'map' => ['member' => 'editor', 'admin' => 'admin', '' => 'billing-viewer']]), [
        'roles' => ['member' => ['org' => 'example.org'], 'admin' => 'not-a-map', '' => ['org' => 'example.org'], 7 => ['org' => 'example.org']],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['editor']);
});

it('never reads a string value under a string key as a role name', function (): void {
    ssoLogin($this, roleMappedProvider(['claim' => 'roles', 'organisation' => null, 'map' => ['admin' => 'admin', 'member' => 'editor']]), [
        'roles' => ['display' => 'admin', 'member' => ['org' => 'example.org']],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['editor']);
});

it('reads both role names and Zitadel role keys from one mixed claim', function (): void {
    ssoLogin($this, roleMappedProvider(['claim' => 'roles', 'organisation' => null, 'map' => ['member' => 'editor', 'admin' => 'admin']]), [
        'roles' => ['admin', 'member' => ['org' => 'example.org']],
    ]);

    expect($this->roleSynchronization->calls[0]['granted'])->toBe(['admin', 'editor']);
});

it('keeps synchronizing the other roles after one that already matches', function (): void {
    $user = new UserWithRoles;
    $user->roleNames = ['admin'];

    (new SpatieRoleSynchronizationService)->synchronize($user, ['admin', 'editor'], ['admin', 'editor']);

    expect($user->roleNames)->toBe(['admin', 'editor']);
});

it('logs the role it had to skip', function (): void {
    Log::spy();
    $user = new UserWithRoles;

    (new SpatieRoleSynchronizationService)->synchronize($user, ['ghost'], ['ghost']);

    Log::shouldHaveReceived('warning')->withArgs(
        fn (string $message): bool => $message === 'OIDC role mapping skipped the role [ghost]: There is no role named `ghost`.',
    );
});

it('logs only the exception class and code when the role cannot be stored', function (): void {
    Log::spy();
    $user = new class extends UserWithRoles
    {
        public function assignRole(string $role): static
        {
            throw new QueryException('testing', 'insert into model_has_roles (model_id) values (?)', ['secret-user-key'], new PDOException('Deadlock found', 40001));
        }
    };

    (new SpatieRoleSynchronizationService)->synchronize($user, ['admin'], ['admin']);

    Log::shouldHaveReceived('warning')->once()->withArgs(
        fn (string $message, array $context = []): bool => $message === 'OIDC role mapping skipped the role [admin] after a database error.'
            && $context === ['exception' => QueryException::class, 'code' => 40001],
    );
    Log::shouldNotHaveReceived('warning', fn (string $message): bool => str_contains($message, 'secret-user-key'));
});

it('refuses a user model without the three Spatie role methods', function (object $user): void {
    (new SpatieRoleSynchronizationService)->synchronize($user, [], ['admin']);
})->throws(LogicException::class, 'Role mapping needs the Spatie HasRoles trait')->with([
    'no role methods' => fn () => new User,
    'only hasRole' => fn () => new class extends User
    {
        public function hasRole(string $role): bool
        {
            return false;
        }
    },
    'no assignRole' => fn () => new class extends User
    {
        public function hasRole(string $role): bool
        {
            return false;
        }

        public function removeRole(string $role): static
        {
            return $this;
        }
    },
    'no removeRole' => fn () => new class extends User
    {
        public function hasRole(string $role): bool
        {
            return false;
        }

        public function assignRole(string $role): static
        {
            return $this;
        }
    },
]);

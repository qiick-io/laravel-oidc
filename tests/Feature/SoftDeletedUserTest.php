<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Events\OidcIdentityLinkedEvent;
use Qiick\Oidc\Events\OidcUserProvisionedEvent;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Tests\Support\SoftDeletingUser;

/*
 * A soft-deleted host account keeps its email (the host's unique index covers it), so
 * SSO must neither link the identity to it nor provision a second account for the
 * address: the login is refused with `deleted_user` and nothing is written.
 */

beforeEach(function (): void {
    Event::fake([OidcIdentityLinkedEvent::class, OidcUserProvisionedEvent::class]);
});

function trashedLocalUser(string $email): SoftDeletingUser
{
    $user = SoftDeletingUser::query()->forceCreate(['name' => 'Ada', 'email' => $email, 'password' => 'not-used']);
    $user->delete();

    return $user;
}

it('refuses to link or provision over a soft-deleted account with the email', function (array $configOverrides, string $storedEmail): void {
    $trashedUser = trashedLocalUser($storedEmail);

    assertRefused(
        ssoLogin($this, fakeProvider(['users.model' => SoftDeletingUser::class, ...$configOverrides])),
        LoginRefusalReasonEnum::DeletedUser,
    );

    expect(UserIdentity::query()->count())->toBe(0)
        ->and(SoftDeletingUser::withTrashed()->count())->toBe(1)
        ->and($trashedUser->refresh()->trashed())->toBeTrue();
    Event::assertNotDispatched(OidcIdentityLinkedEvent::class);
    Event::assertNotDispatched(OidcUserProvisionedEvent::class);
})->with([
    'auto-link' => [['auto_link' => true], 'sso.user@example.com'],
    'JIT' => [['provision_users' => true], 'sso.user@example.com'],
    'JIT and auto-link, stored in another case' => [['provision_users' => true, 'auto_link' => true], 'SSO.User@Example.com'],
]);

it('refuses an identity already linked to an account that was then soft-deleted', function (): void {
    $user = SoftDeletingUser::query()->forceCreate(['name' => 'Ada', 'email' => 'sso.user@example.com', 'password' => 'not-used']);
    UserIdentity::query()->create(['user_id' => $user->id, 'issuer' => 'https://idp.example.com/realms/test', 'subject' => 'fake-subject-1']);
    $user->delete();

    assertRefused(
        ssoLogin($this, fakeProvider(['users.model' => SoftDeletingUser::class, 'provision_users' => true, 'auto_link' => true])),
        LoginRefusalReasonEnum::NoLinkedUser,
    );

    expect(SoftDeletingUser::withTrashed()->count())->toBe(1);
});

it('still provisions when the only account with the email was deleted for good', function (): void {
    trashedLocalUser('sso.user@example.com')->forceDelete();

    ssoLogin($this, fakeProvider(['users.model' => SoftDeletingUser::class, 'provision_users' => true]))->assertRedirect('/');

    expect(SoftDeletingUser::query()->count())->toBe(1);
});

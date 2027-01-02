<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Database\Eloquent\SoftDeletingScope;
use Illuminate\Database\Query\Expression;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Oidc\Contracts\UserProvisioningContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\ClaimStorageLimitsData;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Events\OidcIdentityLinkedEvent;
use Qiick\Oidc\Events\OidcUserProvisionedEvent;
use Qiick\Oidc\Exceptions\InvalidTokenException;
use Qiick\Oidc\Exceptions\LoginRefusedException;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Services\Concerns\PagesUsersByKeyTrait;

/**
 * Maps a validated SSO identity to a local user, in this order:
 *
 * 1. (issuer, sub) already linked: that user. The email does not matter.
 * 2. Otherwise, with auto-link on: the local user with the same email, verified
 *    at the IdP and locally, unless that user is already linked to another identity of this issuer.
 *    Auto-link is a per-provider decision, off by default: an IdP that lets
 *    users choose any email would turn it into an account takeover.
 * 3. Otherwise, with JIT on: a new user, if the email domain is allowed. An
 *    existing account with that email is never duplicated.
 *
 * A soft-deleted account with the email is refused (`DeletedUser`) in steps 2
 * and 3: it is neither linked nor shadowed by a new account.
 * 4. Otherwise the login is refused.
 *
 * Inactive users are always refused.
 */
final readonly class UserLinkingService
{
    use PagesUsersByKeyTrait;

    /**
     * @param  list<string>  $allowedDomains  lower-case; empty allows all
     */
    public function __construct(
        private UserProvisioningContract $userProvisioning,
        private Dispatcher $events,
        private bool $isAutoLinkEnabled,
        private bool $isJitEnabled,
        private bool $isVerifiedEmailRequired,
        private array $allowedDomains,
        private string $emailColumn,
        private ?string $activeColumn,
    ) {}

    /**
     * The login service can validate a new user inside the provisioning
     * transaction, so a refused login rolls back the user, identity and roles.
     *
     * @param  (Closure(UserIdentity, Model&Authenticatable): void)|null  $acceptProvisionedUser
     * @return UserIdentity the linked identity, with its user loaded
     *
     * @throws LoginRefusedException
     * @throws InvalidTokenException when a linking claim contains invalid characters
     */
    public function resolve(AuthenticatedIdentityData $identity, ?Closure $acceptProvisionedUser = null): UserIdentity
    {
        // Apps can call resolve with an identity they constructed themselves.
        IdentityIdentifierService::assertSafeLinkingClaims($identity);
        $linkedIdentity = $this->linkedIdentity($identity);

        if ($linkedIdentity !== null) {
            return $linkedIdentity;
        }

        try {
            return $this->linkOrProvision($identity, $acceptProvisionedUser);
        } catch (LoginRefusedException|UniqueConstraintViolationException $exception) {
            // A concurrent first login of the same (issuer, sub) may have
            // linked it after the lookup above: this login is then that
            // identity and signs in as its user, like any later login.
            return $this->linkedIdentity($identity) ?? throw $exception;
        }
    }

    /**
     * The identity already linked to (issuer, sub), checked for an active user.
     *
     * @throws LoginRefusedException
     */
    private function linkedIdentity(AuthenticatedIdentityData $identity): ?UserIdentity
    {
        $linkedIdentity = UserIdentity::query()
            ->where('issuer', $identity->issuer)
            ->where('subject', $identity->subject)
            ->first();

        if ($linkedIdentity !== null) {
            $this->assertActive($linkedIdentity->user ?? throw new LoginRefusedException(LoginRefusalReasonEnum::NoLinkedUser));
        }

        return $linkedIdentity;
    }

    /**
     * Steps 2 to 4 of the class docblock, for an (issuer, sub) not linked yet.
     *
     * @param  (Closure(UserIdentity, Model&Authenticatable): void)|null  $acceptProvisionedUser
     *
     * @throws LoginRefusedException
     * @throws UniqueConstraintViolationException when a concurrent login inserted a conflicting row
     */
    private function linkOrProvision(AuthenticatedIdentityData $identity, ?Closure $acceptProvisionedUser): UserIdentity
    {
        if (! $this->isAutoLinkEnabled && ! $this->isJitEnabled) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::NoLinkedUser);
        }

        $email = $this->verifiedEmail($identity);
        $existingUser = $this->findUserByEmail($email);

        // A soft-deleted account still owns its address (the host's unique email covers it):
        // never link to it, and never provision a second account for it (fail closed).
        if ($existingUser !== null && $this->isTrashed($existingUser)) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::DeletedUser);
        }

        if ($existingUser !== null) {
            return $this->linkExistingUser($existingUser, $identity, $email);
        }

        if (! $this->isJitEnabled) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::NoLinkedUser);
        }

        return $this->provisionUser($identity, $email, $acceptProvisionedUser);
    }

    /**
     * @throws LoginRefusedException
     */
    private function linkExistingUser(Model&Authenticatable $user, AuthenticatedIdentityData $identity, string $email): UserIdentity
    {
        if (! $this->isAutoLinkEnabled) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::AccountNotLinked);
        }

        $this->assertActive($user);

        if (! $this->hasVerifiedLocalEmail($user)) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::LocalEmailNotVerified);
        }

        $isLinkedToThisIssuer = UserIdentity::query()
            ->where('user_id', $user->getAuthIdentifier())
            ->where('issuer', $identity->issuer)
            ->exists();

        if ($isLinkedToThisIssuer) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::LinkedToAnotherIdentity);
        }

        // The check above and this insert are two statements: a concurrent
        // callback can link the user in between. Unique (user_id, issuer)
        // decides, and the loser is refused like the check would have. The
        // transaction is a savepoint inside an app transaction, so PostgreSQL
        // can roll back the failed insert without aborting the outer one.
        try {
            $linkedIdentity = DB::transaction(fn (): UserIdentity => $this->createIdentity($user, $identity, $email, 'auto_link_email'));
        } catch (UniqueConstraintViolationException) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::LinkedToAnotherIdentity);
        }

        $this->events->dispatch(new OidcIdentityLinkedEvent($linkedIdentity->public_id));

        return $linkedIdentity;
    }

    /**
     * @param  (Closure(UserIdentity, Model&Authenticatable): void)|null  $acceptProvisionedUser
     *
     * @throws LoginRefusedException
     */
    private function provisionUser(AuthenticatedIdentityData $identity, string $email, ?Closure $acceptProvisionedUser): UserIdentity
    {
        $domain = Str::afterLast($email, '@');

        if ($this->allowedDomains !== [] && ! in_array($domain, array_map($this->asciiDomain(...), $this->allowedDomains), true)) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::DomainNotAllowed);
        }

        try {
            $linkedIdentity = DB::transaction(function () use ($identity, $email, $acceptProvisionedUser): UserIdentity {
                $user = $this->userProvisioning->provision($identity, $email);
                $this->assertActive($user);
                $linkedIdentity = $this->createIdentity($user, $identity, $email, 'jit');
                $acceptProvisionedUser?->__invoke($linkedIdentity, $user);

                return $linkedIdentity;
            });
        } catch (UniqueConstraintViolationException $exception) {
            // After rollback, a concurrent provision may own the address.
            // Do not turn provisioning into an auto-link to another subject.
            $existingUser = $this->findUserByEmail($email);

            if ($existingUser === null) {
                throw $exception;
            }

            throw new LoginRefusedException($this->isTrashed($existingUser)
                ? LoginRefusalReasonEnum::DeletedUser
                : LoginRefusalReasonEnum::AccountNotLinked);
        }

        $this->events->dispatch(new OidcUserProvisionedEvent($linkedIdentity->public_id));

        return $linkedIdentity;
    }

    /**
     * Snapshot link-time profile claims onto the new row.
     * Trust-sensitive login metadata is written later on every login.
     */
    private function createIdentity(
        Model&Authenticatable $user,
        AuthenticatedIdentityData $identity,
        string $email,
        string $linkMethod,
    ): UserIdentity {
        $preferredUsername = $identity->claim('preferred_username');
        $displayName = $identity->claim('name');

        $linkedIdentity = UserIdentity::query()->create([
            'user_id' => $user->getAuthIdentifier(),
            'issuer' => $identity->issuer,
            'subject' => $identity->subject,
            'link_method' => $linkMethod,
            'email_at_link' => $email,
            'email_verified_at_link' => $this->emailVerifiedClaim($identity),
            'preferred_username_at_link' => $this->displaySnapshot($preferredUsername),
            'name_at_link' => $this->displaySnapshot($displayName),
        ]);

        return $linkedIdentity->setRelation('user', $user);
    }

    /** OIDC Core 5.1 display claims can be shortened for storage. */
    private function displaySnapshot(mixed $claim): ?string
    {
        // PostgreSQL text cannot store a NUL in an otherwise valid JSON string.
        $display = is_string($claim) ? str_replace("\0", '', $claim) : '';

        return $display !== ''
            ? mb_substr($display, 0, ClaimStorageLimitsData::DISPLAY_SNAPSHOT, 'UTF-8')
            : null;
    }

    /**
     * The lower-cased email claim, checked against `email_verified` (OIDC Core
     * 5.1). An internationalised domain is returned in its ASCII form (RFC 5891
     * A-labels): one spelling per mailbox, which no database collation can
     * confuse with an unaccented domain.
     *
     * @throws LoginRefusedException
     */
    private function verifiedEmail(AuthenticatedIdentityData $identity): string
    {
        $email = $identity->claim('email');

        // OIDC Core 5.4 lets an IdP release the email at userinfo only (as
        // Signaculum does), so a missing claim usually means userinfo is off.
        if (! is_string($email) || trim($email) === '') {
            throw new LoginRefusedException(LoginRefusalReasonEnum::EmailNotReleased);
        }

        $email = trim($email);
        $asciiDomain = $this->asciiDomain(mb_strtolower(Str::afterLast($email, '@')));
        $email = Str::contains($email, '@') ? Str::beforeLast($email, '@').'@'.$asciiDomain : $email;

        // Validate the local part as supplied. Unicode case mapping can turn a different mailbox into ASCII.
        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::EmailMissing);
        }

        if ($this->isVerifiedEmailRequired && $this->emailVerifiedClaim($identity) !== true) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::EmailNotVerified);
        }

        return strtolower($email);
    }

    /**
     * The A-label form of an internationalised domain, or the domain as it is. Nontransitional
     * processing keeps `straße` and `strasse` apart, which are different owners. A spelling
     * that only maps to another domain, such as full-width letters, stays as it is and fails
     * the email check.
     */
    private function asciiDomain(string $domain): string
    {
        // idn_to_ascii() throws on an empty domain and answers false for one it cannot convert.
        $asciiDomain = $domain === '' ? $domain : (idn_to_ascii($domain, IDNA_NONTRANSITIONAL_TO_ASCII) ?: $domain);

        return $this->unicodeDomain($asciiDomain) === $domain ? $asciiDomain : $domain;
    }

    private function unicodeDomain(string $asciiDomain): string
    {
        return $asciiDomain === '' ? $asciiDomain : (idn_to_utf8($asciiDomain, IDNA_NONTRANSITIONAL_TO_UNICODE) ?: $asciiDomain);
    }

    /**
     * The `email_verified` claim (OIDC Core 5.1) as a boolean, or null when
     * the IdP did not send one. Some IdPs send it as the string "true".
     */
    private function emailVerifiedClaim(AuthenticatedIdentityData $identity): ?bool
    {
        return match ($identity->claim('email_verified')) {
            true, 'true' => true,
            false, 'false' => false,
            default => null,
        };
    }

    /**
     * Anyone can register an address that is not theirs. Linking its owner's SSO identity to such an
     * account would share it with the person who still knows the password. So an account without proof
     * is refused, also when the model has no verification at all. The raw attribute never throws for a
     * missing column, unlike the property under Laravel's strict models.
     */
    private function hasVerifiedLocalEmail(Model&Authenticatable $user): bool
    {
        return $user instanceof MustVerifyEmail
            ? $user->hasVerifiedEmail()
            : ($user->getAttributes()['email_verified_at'] ?? null) !== null;
    }

    /**
     * Case-insensitive lookup with a literal LIKE pattern. An explicit escape
     * character keeps backslashes literal on all engines. The final PHP
     * comparison protects the match from collations that also ignore accents.
     * A local address may spell an internationalised domain either way.
     */
    private function findUserByEmail(string $email): (Model&Authenticatable)|null
    {
        $userModel = UserIdentity::userModel();
        $users = $userModel::query();

        if ($this->usesSoftDeletes($userModel)) {
            $users->withoutGlobalScope(SoftDeletingScope::class);
        }

        $query = $users->getQuery();
        $operator = $query->getGrammar() instanceof PostgresGrammar ? 'ilike' : 'like';
        $unicodeSpelling = Str::beforeLast($email, '@').'@'.$this->unicodeDomain(Str::afterLast($email, '@'));
        // Keyed by itself, so an ASCII domain is looked up once.
        $spellings = [$email => $email, $unicodeSpelling => $unicodeSpelling];
        $users->where(function (Builder $anySpelling) use ($spellings, $operator): void {
            foreach ($spellings as $spelling) {
                $pattern = strtr($spelling, ['!' => '!!', '%' => '!%', '_' => '!_']);
                // Qualified, as the model's global scopes may join another table with the same column.
                $anySpelling->orWhere($anySpelling->qualifyColumn($this->emailColumn), $operator, new Expression("? escape '!'"));
                $anySpelling->getQuery()->addBinding($pattern, 'where');
            }
        });

        $matchingUser = null;

        // Id-ordered pages, stopping at the second canonical match: a legacy user table
        // without normalised uniqueness can hold many rows the collation matches.
        foreach (self::lazyUsersByKey($users) as $candidate) {
            $candidateEmail = $candidate->getAttribute($this->emailColumn);

            if (! is_string($candidateEmail) || ! Str::contains($candidateEmail, '@')) {
                continue;
            }

            $localPart = strtolower(Str::beforeLast($candidateEmail, '@'));
            $domain = mb_strtolower(Str::afterLast($candidateEmail, '@'));

            if (! in_array($localPart.'@'.$domain, $spellings, true)) {
                continue;
            }

            if ($matchingUser !== null) {
                throw new LoginRefusedException(LoginRefusalReasonEnum::AmbiguousLocalEmail);
            }

            $matchingUser = $candidate;
        }

        /** @var (Model&Authenticatable)|null */
        return $matchingUser;
    }

    /**
     * @param  class-string<Model>  $userModel
     */
    private function usesSoftDeletes(string $userModel): bool
    {
        return in_array(SoftDeletes::class, class_uses_recursive($userModel), true);
    }

    private function isTrashed(Model $user): bool
    {
        return $this->usesSoftDeletes($user::class) && method_exists($user, 'trashed') && $user->trashed() === true;
    }

    /**
     * @throws LoginRefusedException
     */
    private function assertActive(Model $user): void
    {
        if ($this->activeColumn !== null && ! $user->getAttribute($this->activeColumn)) {
            throw new LoginRefusedException(LoginRefusalReasonEnum::InactiveUser);
        }
    }
}

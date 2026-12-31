<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use LogicException;
use Qiick\Oidc\Contracts\SecondFactorChallengeContract;
use Qiick\Oidc\Contracts\UserClaimSynchronizationContract;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Enums\LoginRefusalReasonEnum;
use Qiick\Oidc\Events\OidcLoginSucceededEvent;
use Qiick\Oidc\Exceptions\LoginRefusedException;
use Qiick\Oidc\Models\UserIdentity;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns a validated SSO identity into a local login:
 * 1. resolve the local user (linking, auto-link, JIT);
 * 2. record authentication metadata, map roles, sync claims and decide
 *    whether this user needs a local challenge. A refusal rolls back JIT;
 * 3. hand over to a pending challenge or log in, regenerate the session ID,
 *    keep the identity for logout and announce it.
 *
 * No remember-me cookie is set: a session restored from it holds no SSO
 * identity, so the IdP could not end it (Back-Channel Logout 1.0, section 2.7).
 */
final readonly class OidcLoginService
{
    public function __construct(
        private UserLinkingService $userLinking,
        private RoleMappingService $roleMapping,
        private UserClaimSynchronizationContract $userClaimSynchronization,
        private MultiFactorClaimService $multiFactorClaims,
        private SecondFactorChallengeContract $secondFactorChallenge,
        private IdentitySessionService $identitySession,
        private SsoLoginAuthorizationService $authorizations,
        private AuthFactory $auth,
        private Dispatcher $events,
        private string $guardName,
    ) {}

    /**
     * @return Response|null the app's second-factor challenge to send the browser to,
     *                       or null when the user is now signed in
     *
     * @throws LoginRefusedException when no local user may sign in with this identity
     * @throws QueryException when the database fails; its message holds the query bindings, so never log it
     */
    public function login(Request $request, AuthenticatedIdentityData $identity): ?Response
    {
        $challenge = null;
        $hasPreparedLogin = false;
        $linkedIdentity = $this->userLinking->resolve($identity, function (UserIdentity $linkedIdentity, Model&Authenticatable $user) use ($request, $identity, &$challenge, &$hasPreparedLogin): void {
            $challenge = $this->prepareLogin($request, $linkedIdentity, $user, $identity);
            $hasPreparedLogin = true;
        });
        $user = $linkedIdentity->user ?? throw new LogicException('A resolved identity always has its user.');

        if (! $hasPreparedLogin) {
            $challenge = $this->prepareLogin($request, $linkedIdentity, $user, $identity);
        }

        if ($challenge !== null) {
            $this->identitySession->rememberPending($request->session(), $identity, $this->authIdentifier($user), $this->guardName);

            return $challenge;
        }

        $guard = $this->auth->guard($this->guardName);

        if (! $guard instanceof StatefulGuard) {
            throw new LogicException('SSO login needs a stateful (session) guard as the default guard.');
        }

        $this->authorizations->recordCallbackLogin($this->guardName, $user);
        $guard->login($user);

        $session = $request->session();
        $session->regenerate();
        $this->identitySession->remember($session, $identity);

        $this->events->dispatch(new OidcLoginSucceededEvent($linkedIdentity->public_id));

        return null;
    }

    /**
     * Local MFA policy can depend on this login's roles and profile claims.
     * For JIT users these writes run inside the provisioning transaction.
     *
     * @throws LoginRefusedException
     */
    private function prepareLogin(
        Request $request,
        UserIdentity $linkedIdentity,
        Model&Authenticatable $user,
        AuthenticatedIdentityData $identity,
    ): ?Response {
        $authenticationTime = $identity->authTime();
        // The portable bounds of the MySQL DATETIME column, in Unix seconds (UTC).
        $earliestStorableAuthenticationTime = -30_610_224_000;
        $latestStorableAuthenticationTime = 253_402_300_799;

        $linkedIdentity->forceFill([
            'last_login_at' => Date::now(),
            'last_auth_time_at' => $authenticationTime !== null
                && $authenticationTime >= $earliestStorableAuthenticationTime
                && $authenticationTime <= $latestStorableAuthenticationTime
                ? Date::createFromTimestamp($authenticationTime, 'UTC')
                : null,
            'last_acr' => $identity->acr(),
            'last_amr' => $identity->amr(),
            'last_id_token_alg' => $identity->idTokenAlgorithm(),
        ])->save();

        $this->roleMapping->apply($user, $identity);
        $this->userClaimSynchronization->synchronize($user, $identity);

        if (! $this->secondFactorChallenge->isRequired($user) || $this->multiFactorClaims->isSatisfied($identity)) {
            return null;
        }

        $challenge = $this->secondFactorChallenge->challenge($request, $user);

        if ($challenge === null) {
            $reason = LoginRefusalReasonEnum::SecondFactorUnavailable;
            Log::warning('OIDC login refused because the required second-factor challenge is unavailable.', [
                'reason' => $reason->value,
                'request_id' => (string) Str::uuid(),
            ]);

            throw new LoginRefusedException($reason);
        }

        return $challenge;
    }

    private function authIdentifier(Authenticatable $user): int|string
    {
        $userId = $user->getAuthIdentifier();

        return is_int($userId) || is_string($userId) ? $userId : throw new LogicException('The user auth identifier must be an int or a string.');
    }
}

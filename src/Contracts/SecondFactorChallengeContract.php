<?php

declare(strict_types=1);

namespace Qiick\Oidc\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The app's own second factor for a user whose IdP login lacks signed MFA
 * proof, so SSO never lowers the bar a local login has to clear.
 *
 * The default starts Laravel Fortify's challenge when 2FA is required by
 * `oidc.mfa.required` or the user has enabled it for their own account. Apps
 * can bind an implementation that reads their own enrollment policy.
 */
interface SecondFactorChallengeContract
{
    /**
     * Whether this user must pass a second factor to sign in.
     */
    public function isRequired(Model&Authenticatable $user): bool;

    /**
     * Starts the app's challenge for a user who is not signed in yet. The
     * challenge must end with Auth::login() on the app's default guard (the
     * Login event completes the SSO session). In SSO-only mode, call
     * SsoLoginAuthorizationService::recordSecondFactor() right before that
     * Auth::login(), or the login is refused. Return null when the challenge
     * cannot be started. When this contract required MFA, the package logs
     * and refuses that login.
     *
     * @param  bool  $shouldRemember  always false: an SSO login sets no remember-me cookie
     */
    public function challenge(Request $request, Model&Authenticatable $user, bool $shouldRemember): ?Response;
}

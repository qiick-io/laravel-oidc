<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Validated;
use Illuminate\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Validation\ValidationException;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Listeners\RecordFortifySecondFactorListener;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;

it('resolves login listeners from each worker request even when the dispatcher is shared', function (string $loginMethod): void {
    $isWorkerSsoOnly = $loginMethod !== 'password';
    fakeProvider(['sso_only' => $isWorkerSsoOnly]);
    $user = localUser();
    $worker = app();
    $events = $worker->make(Dispatcher::class);
    $worker->make(SsoLoginAuthorizationService::class);

    for ($requestNumber = 0; $requestNumber < 2; $requestNumber++) {
        $requestApp = clone $worker;
        $requestApp->forgetScopedInstances();
        $requestApp->instance('config', clone $worker->make('config'));
        $requestApp->make('config')->set('oidc.sso_only', true);
        $session = browserSession();
        $requestApp->instance('request', browserRequest('http://localhost/login', $session));
        Container::setInstance($requestApp);

        try {
            if ($loginMethod === 'password') {
                expect(fn () => $events->dispatch(new Validated('web', $user)))->toThrow(ValidationException::class);

                continue;
            }

            if ($loginMethod === 'callback') {
                $requestApp->make(SsoLoginAuthorizationService::class)->recordCallbackLogin('web', $user);
            } else {
                $identity = new AuthenticatedIdentityData('https://idp.example.com', 'subject', [], 'id-token', 'access-token', null);
                $requestApp->make(IdentitySessionService::class)->rememberPending($session, $identity, $user->id, 'web');
                $events->dispatch(RecordFortifySecondFactorListener::FORTIFY_EVENT, [(object) ['user' => $user]]);
            }

            $events->dispatch(new Login('web', $user, false));
            expect($session->has(IdentitySessionService::SESSION_KEY))->toBe($loginMethod === 'second factor')
                ->and($requestApp->make(SsoLoginAuthorizationService::class)->hasPromotedPendingSsoIdentity('web', $user))
                ->toBe($loginMethod === 'second factor');
        } finally {
            Container::setInstance($worker);
        }
    }

    expect($worker->make('config')->get('oidc.sso_only'))->toBe($isWorkerSsoOnly)
        ->and($worker->make(SsoLoginAuthorizationService::class)->hasPromotedPendingSsoIdentity('web', $user))->toBeFalse();
})->with(['callback', 'second factor', 'password']);

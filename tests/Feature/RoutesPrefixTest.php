<?php

declare(strict_types=1);

namespace Qiick\Oidc\Tests\Feature;

use Illuminate\Foundation\Application;
use Qiick\Oidc\Testing\FakeIdentityProvider;
use Qiick\Oidc\Tests\Support\PackageTestCase;

/**
 * A route prefix takes effect at boot, before the provider builds its default callback URI.
 */
final class RoutesPrefixTest extends PackageTestCase
{
    public function test_completes_sso_using_the_prefixed_callback_route(): void
    {
        $identityProvider = FakeIdentityProvider::fake();
        $user = localUser();
        linkIdentity($user);

        $authorizationUrl = $this->get('/sso/redirect')->assertRedirect()->headers->get('Location');
        $this->assertIsString($authorizationUrl);

        $callbackUrl = $identityProvider->authorize($authorizationUrl);
        $this->get($callbackUrl)->assertRedirect('/');

        $this->assertAuthenticatedAs($user);
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('oidc.routes.prefix', 'sso');
    }
}

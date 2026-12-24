<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Log;
use Qiick\Oidc\Testing\FakeIdentityProvider;

/*
 * An app can change `oidc.*` after boot, so the redirects check the landing
 * pages again: a value that leaves the app falls back to the shipped default.
 */

it('never leaves the app after a successful login, a failed login or a logout', function (string $destination): void {
    Log::spy();
    $identityProvider = FakeIdentityProvider::fake(configOverrides: [
        'provision_users' => true,
        'home' => $destination,
        'login_url' => $destination,
        'logout.redirect_to' => $destination,
    ]);

    $this->get('/auth/oidc/logged-out?state=attacker')->assertRedirect('http://localhost');
    $this->get('/auth/oidc/callback?state=attacker&code=x')->assertRedirect('http://localhost/login')->assertSessionHasErrors('email');
    ssoLogin($this, $identityProvider)->assertRedirect('http://localhost');

    foreach (['oidc.home', 'oidc.login_url', 'oidc.logout.redirect_to'] as $key) {
        Log::shouldHaveReceived('warning')->withArgs(fn (string $message): bool => str_starts_with($message, "{$key} is not a path"))->once();
    }
})->with([
    'absolute' => 'https://evil.example/phish',
    'protocol-relative' => '//evil.example',
]);

it('lands on the configured pages of the app', function (): void {
    Log::spy();
    $identityProvider = FakeIdentityProvider::fake(configOverrides: [
        'provision_users' => true,
        'home' => '/dashboard',
        'login_url' => '/sign-in',
        'logout.redirect_to' => '/goodbye',
    ]);

    $this->get('/auth/oidc/logged-out')->assertRedirect('/goodbye');
    $this->get('/auth/oidc/callback?state=attacker&code=x')->assertRedirect('/sign-in');
    ssoLogin($this, $identityProvider)->assertRedirect('/dashboard');

    Log::shouldNotHaveReceived('warning', fn (string $message): bool => str_contains($message, 'is not a path'));
});

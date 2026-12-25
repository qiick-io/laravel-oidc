<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;
use Qiick\Oidc\Services\IdentityProviderBackoffService;

beforeEach(function (): void {
    $this->freezeSecond();
    $this->fetches = 0;
    $this->isDown = true;
    $this->attempt = function (): string {
        try {
            return app(IdentityProviderBackoffService::class)->attempt('test-document', function (): string {
                $this->fetches++;

                return $this->isDown ? throw new IdentityProviderRequestException('down') : 'document';
            });
        } catch (IdentityProviderRequestException $exception) {
            return $exception->getMessage() === 'down' ? 'failed' : 'refused';
        }
    };
});

it('waits longer after every failure, up to the configured maximum', function (): void {
    expect(($this->attempt)())->toBe('failed');

    foreach ([5, 10, 20, 30, 30] as $pauseSeconds) {
        $this->travel($pauseSeconds - 1)->seconds();
        expect(($this->attempt)())->toBe('refused');
        $this->travel(1)->seconds();
        expect(($this->attempt)())->toBe('failed');
    }

    expect($this->fetches)->toBe(6);
});

it('lets one request try when a pause ends', function (): void {
    ($this->attempt)();
    $this->travel(5)->seconds();
    $outcomeOfSecondRequest = null;

    app(IdentityProviderBackoffService::class)->attempt('test-document', function () use (&$outcomeOfSecondRequest): string {
        $outcomeOfSecondRequest = ($this->attempt)();

        return 'document';
    });

    expect($outcomeOfSecondRequest)->toBe('refused');
});

it('forgets the failures after a success', function (): void {
    ($this->attempt)();
    $this->travel(5)->seconds();
    $this->isDown = false;
    expect(($this->attempt)())->toBe('document')
        ->and(($this->attempt)())->toBe('document')
        ->and(Cache::get('test-document:failure'))->toBeNull();
});

it('does not wait when the cooldown is 0', function (): void {
    Config::set('oidc.cache.jwks_refetch_cooldown_seconds', 0);

    expect(($this->attempt)())->toBe('failed')
        ->and(($this->attempt)())->toBe('failed');
});

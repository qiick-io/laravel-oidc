<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Closure;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Qiick\Oidc\Exceptions\IdentityProviderRequestException;

/**
 * Remembers that a document of the IdP could not be fetched, so an outage does
 * not make every request wait for the timeout again. The logout endpoint and
 * the login redirect are public: without this pause anyone could hold all PHP
 * workers while the IdP is down.
 *
 * After a failure the package waits 5 seconds, then 10, then 20, up to the
 * configured maximum. When a pause ends, the atomic cache add lets one request
 * try; the others are still refused at once. A success ends the pauses.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class IdentityProviderBackoffService
{
    private const int FIRST_PAUSE_SECONDS = 5;

    /** Long enough that the pauses keep growing between two attempts of a quiet app. */
    private const int FAILURE_MEMORY_SECONDS = 3600;

    public function __construct(
        private CacheRepository $cache,
        private int $maximumPauseSeconds,
    ) {}

    /**
     * @template TDocument
     *
     * @param  Closure(): TDocument  $fetch
     * @return TDocument
     *
     * @throws IdentityProviderRequestException when the fetch fails, or at once during a pause
     */
    public function attempt(string $cacheKey, Closure $fetch): mixed
    {
        // Zero disables the pause, as it does for the JWKS refetch cooldown.
        if ($this->maximumPauseSeconds === 0) {
            return $fetch();
        }

        $lastPause = $this->cache->get($this->failureKey($cacheKey));
        $lastPauseSeconds = is_int($lastPause) ? $lastPause : 0;

        if ($lastPauseSeconds > 0 && ! $this->cache->add($this->pauseKey($cacheKey), true, $lastPauseSeconds)) {
            throw new IdentityProviderRequestException('The identity provider could not be read a moment ago. The package waits before it asks again.');
        }

        try {
            $document = $fetch();
        } catch (IdentityProviderRequestException $exception) {
            $pauseSeconds = min($this->maximumPauseSeconds, max(self::FIRST_PAUSE_SECONDS, $lastPauseSeconds * 2));
            $this->cache->put($this->pauseKey($cacheKey), true, $pauseSeconds);
            $this->cache->put($this->failureKey($cacheKey), $pauseSeconds, self::FAILURE_MEMORY_SECONDS);

            throw $exception;
        }

        if ($lastPauseSeconds > 0) {
            $this->reset($cacheKey);
        }

        return $document;
    }

    public function reset(string $cacheKey): void
    {
        $this->cache->forget($this->failureKey($cacheKey));
        $this->cache->forget($this->pauseKey($cacheKey));
    }

    private function failureKey(string $cacheKey): string
    {
        return "{$cacheKey}:failure";
    }

    private function pauseKey(string $cacheKey): string
    {
        return "{$cacheKey}:pause";
    }
}

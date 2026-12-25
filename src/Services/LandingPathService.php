<?php

declare(strict_types=1);

namespace Qiick\Oidc\Services;

use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Log;

/**
 * Keeps the configured landing pages (`oidc.home`, `oidc.login_url` and
 * `oidc.logout.redirect_to`) on this application, so a wrong value cannot turn
 * the login and logout redirects into open redirects (RFC 9700 §4.11).
 *
 * @internal Not part of the public API (docs/public-api.md).
 */
final class LandingPathService
{
    /**
     * A single leading slash, then no backslash, whitespace or control
     * character: browsers read `/\host` as `//host` and drop tabs and newlines.
     */
    public static function isLocalPath(mixed $value): bool
    {
        return is_string($value) && preg_match('~^/(?!/)[^\\\\\x00-\x20\x7F]*$~D', $value) === 1;
    }

    /** An absolute http or https URL with a host, without the characters browsers drop or rewrite. */
    public static function isWebAddress(string $value): bool
    {
        return preg_match('~^https?://[^/\\\\\x00-\x20\x7F][^\\\\\x00-\x20\x7F]*$~Di', $value) === 1;
    }

    /**
     * The boot check cannot see a value the app sets later, so the redirect
     * checks again and falls back to the shipped default.
     */
    public static function fromConfig(string $key, string $default): string
    {
        $path = Config::get($key);

        if (is_string($path) && self::isLocalPath($path)) {
            return $path;
        }

        Log::warning("{$key} is not a path on this application; redirecting to {$default} instead.");

        return $default;
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Oidc\Factories;

use Closure;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Wraps a secret in a closure for data objects. A public or private string property shows in
 * var_export(), an array cast and Symfony VarDumper (dump(), dd()), which ignores __debugInfo()
 * for declared properties. A closure keeps the value out of all of them, and the captured
 * SensitiveParameterValue stays hidden in native dumps and stack traces.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final class SecretReaderFactory
{
    /**
     * @template TSecret of string|null
     *
     * @param  TSecret  $secret
     * @return Closure(): TSecret
     */
    public static function make(#[SensitiveParameter] ?string $secret): Closure
    {
        $sensitiveSecret = new SensitiveParameterValue($secret);

        return static function () use ($sensitiveSecret): ?string {
            /** @var TSecret $value */
            $value = $sensitiveSecret->getValue();

            return $value;
        };
    }
}

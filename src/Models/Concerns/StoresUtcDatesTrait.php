<?php

declare(strict_types=1);

namespace Qiick\Oidc\Models\Concerns;

use Carbon\CarbonInterface;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;

/**
 * Eloquent uses this conversion for both hydration and persistence, including
 * automatic timestamps. A database date without an offset represents UTC.
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
trait StoresUtcDatesTrait
{
    protected function asDateTime($value): CarbonInterface
    {
        if (! is_string($value) || is_numeric($value)) {
            return parent::asDateTime($value)->avoidMutation()->utc();
        }

        try {
            $date = Date::createFromFormat($this->getDateFormat(), $value, 'UTC');
        } catch (InvalidArgumentException) {
            $date = null;
        }

        return ($date ?: Date::parse($value, 'UTC'))->utc();
    }
}

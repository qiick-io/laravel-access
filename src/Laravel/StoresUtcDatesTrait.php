<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Support\Facades\Date;
use InvalidArgumentException;

/** Keeps the package's timezone-free database dates consistent with its SQL readers.
 *
 * @internal
 */
trait StoresUtcDatesTrait
{
    protected function asDateTime($value)
    {
        if (! is_string($value) || is_numeric($value)) {
            return parent::asDateTime($value)->avoidMutation()->utc();
        }

        if ($this->isStandardDateFormat($value)) {
            return Date::parse($value, 'UTC')->startOfDay();
        }

        try {
            $date = Date::createFromFormat($this->getDateFormat(), $value, 'UTC');
        } catch (InvalidArgumentException) {
            $date = null;
        }

        return ($date ?: Date::parse($value, 'UTC'))->utc();
    }
}

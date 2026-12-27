<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Illuminate\Container\Container;
use Illuminate\Contracts\Foundation\Application;
use LogicException;

/**
 * The fakes ship with the package, so a binding left in a product provider
 * would switch off a check, such as two-factor enrolment, without a sign.
 * Construction fails instead. A plain unit test without a Laravel application
 * is allowed, because no request can be served there.
 *
 * @internal
 */
trait RefusesProductionUseTrait
{
    private static function ensureUnitTestRun(): void
    {
        $application = Container::getInstance();

        if ($application instanceof Application && ! $application->runningUnitTests()) {
            throw new LogicException(self::class.' is test-only; bind the product implementation of its contract.');
        }
    }
}

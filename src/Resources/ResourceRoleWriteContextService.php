<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Database\Eloquent\Model;
use LogicException;

/** Tracks the one model currently allowed to use Spatie's pivot mutators.
 *
 * @internal
 */
final class ResourceRoleWriteContextService
{
    private ?Model $subject = null;

    /** @param Closure(): void $write */
    public function run(Model $subject, Closure $write): void
    {
        if ($this->subject !== null || $subject->getConnection()->transactionLevel() < 1) {
            throw new LogicException('Role mutation needs its guarded transaction.');
        }

        $this->subject = $subject;

        try {
            $write();
        } finally {
            $this->subject = null;
        }
    }

    public function assertHeld(Model $subject): void
    {
        if ($this->subject !== $subject || $subject->getConnection()->transactionLevel() < 1) {
            throw new LogicException('Use the guarded Access role action for resource subjects.');
        }
    }
}

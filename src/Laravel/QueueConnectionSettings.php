<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

/**
 * Whether a queue connection runs its jobs inside the dispatching process.
 * Decided by the configured driver, not the connection name, so a sync
 * connection under another name keeps the caller's actor and team, and a
 * connection named "sync" with another driver is treated as a worker.
 *
 * @internal
 */
final class QueueConnectionSettings
{
    public static function isAsync(string $connectionName): bool
    {
        return config("queue.connections.{$connectionName}.driver") !== 'sync';
    }
}

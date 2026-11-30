<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

/**
 * Whether a queue connection runs its jobs inside the dispatching process.
 * Decided by the configured driver, not the connection name, so a sync
 * connection under another name keeps the caller's actor and team, and a
 * connection named "sync" with another driver is treated as a worker.
 *
 * The in-process drivers are Laravel's SyncQueue family: `sync` runs the job
 * at once, `deferred` after the response in the same process, and
 * `background` in a child process that starts with no request context, where
 * the nested framing restores nothing it did not set.
 *
 * @internal
 */
final class QueueConnectionSettings
{
    private const array IN_PROCESS_DRIVERS = ['sync', 'deferred', 'background'];

    public static function isAsync(string $connectionName): bool
    {
        return ! in_array(config("queue.connections.{$connectionName}.driver"), self::IN_PROCESS_DRIVERS, true);
    }
}

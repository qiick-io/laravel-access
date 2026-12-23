<?php

declare(strict_types=1);

namespace Qiick\Access\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Resources\ResourceGrantSnapshotService;
use Qiick\Access\SuperAdminMutex;

/** Retires grant terms with their retained grants and preserves source high-water marks.
 *
 * @internal
 */
final class PruneResourceGrantsCommand extends Command
{
    protected $signature = 'access:prune-resource-grants {--dry-run}';

    protected $description = 'Prune expired or revoked resource grants after their retained audit window';

    /** One hundred years. Past the range of a date, a longer retention would wrap around and delete live grants. */
    private const int MAXIMUM_RETENTION_DAYS = 36500;

    public function handle(DatabaseManager $database, ResourceGrantGovernanceContract $governance): int
    {
        $connection = $database->connection();
        $cutoff = now('UTC')->subDays(min(config()->integer('access.resource_grants.prune_days'), self::MAXIMUM_RETENTION_DAYS))->format('Y-m-d H:i:s');
        $candidates = $connection->table('resource_grants')->useWritePdo()->where(function (Builder $eligible) use ($cutoff): void {
            $eligible->where('revoked_at', '<=', $cutoff)->orWhere(function (Builder $expired) use ($cutoff): void {
                $expired->whereNull('revoked_at')->where('expires_at', '<=', $cutoff);
            });
        });

        if ($this->option('dry-run')) {
            $this->line(sprintf('%d', $candidates->count()));

            return self::SUCCESS;
        }

        SuperAdminMutex::assertCommittedIsolation($connection);
        $candidates->chunkById(100, static function ($grants) use ($connection, $governance): void {
            $connection->transaction(static function () use ($connection, $governance, $grants): void {
                SuperAdminMutex::acquire($connection);

                foreach ($grants as $candidate) {
                    $row = $connection->table('resource_grants')->where('id', $candidate->id)->lockForUpdate()->first();

                    if ($row !== null) {
                        $governance->record($connection, 'prune', ResourceGrantSnapshotService::governance($connection, (array) $row), null);
                        $connection->table('resource_grants')->where('id', $candidate->id)->delete();
                    }
                }
            });
        });

        return self::SUCCESS;
    }
}

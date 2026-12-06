<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\Connectors\ConnectionFactory;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use PDOException;
use WeakMap;

/** Detects committed changes to the resource subjects visible to a reader.
 *
 * @internal
 */
final class ResourceEpochService
{
    /** @var WeakMap<Connection, Connection> */
    private readonly WeakMap $primaries;

    public function __construct(private readonly ConnectionFactory $connections)
    {
        $this->primaries = new WeakMap;
    }

    /** Version the partition key independently of the grant row format. */
    public static function subject(string $kind, int|string $identity): string
    {
        return 'sha256:v1:'.hash('sha256', sprintf('%s:%s', $kind, $identity));
    }

    /** Call under the Access write mutex and inside the domain transaction. */
    public static function advance(Connection $database, ?string $boundary, string $kind, int|string $identity): void
    {
        $epochs = $database->table('resource_grant_epochs');
        $partition = ['boundary_key' => $boundary ?? 'instance', 'subject_key' => self::subject($kind, $identity)];
        $epochs->insertOrIgnore($partition);
        $epochs->where($partition)->increment('version');
    }

    /**
     * Membership and role changes only affect a persisted human principal
     * in this boundary. Subsequent principal activation has its own epoch.
     */
    public static function advanceForUser(Connection $database, ?string $boundary, Authenticatable $user): void
    {
        $principal = $database->table('principals')->where('organisation_id', $boundary)
            ->where('type', 'user')->where('user_id', $user->getAuthIdentifier())->value('id');

        if (is_string($principal)) {
            self::advance($database, $boundary, 'principal', $principal);
        }
    }

    /**
     * The deciding SQL runs on the caller's connection. A single reusable,
     * nonlocking primary session compares committed epochs with its snapshot.
     * An epoch ahead of the snapshot requires retrying the whole transaction.
     *
     * @param  Closure(): array<string, list<string>>  $subjectsByBoundary
     */
    public function assertCurrent(Connection $database, Closure $subjectsByBoundary): void
    {
        if ($database->getDriverName() === 'sqlite' && $database->getDatabaseName() === ':memory:') {
            return;
        }

        $query = $database->table('resource_grant_epochs')->useWritePdo()->select(['boundary_key', 'subject_key', 'version'])
            ->where('boundary_key', 'registry');

        foreach ($subjectsByBoundary() as $boundary => $subjects) {
            $query->orWhere(static function (Builder $epochs) use ($boundary, $subjects): void {
                $epochs->where('boundary_key', $boundary)->whereIn('subject_key', $subjects);
            });
        }

        /** @var Collection<int, object{boundary_key: string, subject_key: string, version: int|numeric-string}> $snapshotEpochs */
        $snapshotEpochs = (clone $query)->get();
        $snapshot = [];

        foreach ($snapshotEpochs as $epoch) {
            $snapshot[$epoch->boundary_key][$epoch->subject_key] = $epoch->version;
        }

        $primary = $this->primaries[$database] ??= $this->primary($database);
        /** @var Collection<int, object{boundary_key: string, subject_key: string, version: int|numeric-string}> $committed */
        $committed = $primary->query()->fromSub($query, 'access_committed_epochs')->useWritePdo()->get();

        foreach ($committed as $epoch) {
            if ($epoch->version > ($snapshot[$epoch->boundary_key][$epoch->subject_key] ?? 0)) {
                throw new PDOException('SQLSTATE[40001]: Serialization failure: resource authorization changed; retry the transaction.', 40001);
            }
        }
    }

    private function primary(Connection $database): Connection
    {
        /** @var array<string, mixed> $configuration */
        $configuration = $database->getConfig();
        $name = $database->getName();
        $connections = $this->connections;
        $primary = $connections->make($configuration, $name);
        $primary->setReconnector(static function (Connection $disconnected) use ($connections, $configuration, $name): void {
            // Replace only the epoch session PDO, never the reader's transaction.
            $fresh = $connections->make($configuration, $name);
            $disconnected->setPdo($fresh->getRawPdo());
        });

        return $primary;
    }
}

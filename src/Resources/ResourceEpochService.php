<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\Connectors\ConnectionFactory;
use Illuminate\Database\Query\Builder;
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

    /** Generate a stable key without retaining an unhashed user identifier. */
    public static function subject(string $kind, int|string $identity): string
    {
        return hash('sha256', sprintf('%s:%s', $kind, $identity));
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
     * @param  Closure(): list<string>  $subjects
     */
    public function assertCurrent(Connection $database, ?string $boundary, Closure $subjects): void
    {
        if ($database->getDriverName() === 'sqlite' && $database->getDatabaseName() === ':memory:') {
            return;
        }

        $query = $database->table('resource_grant_epochs')->useWritePdo()->select(['subject_key', 'version'])
            ->where(function (Builder $epochs) use ($boundary, $subjects): void {
                $epochs->where('boundary_key', $boundary ?? 'instance')->whereIn('subject_key', $subjects());
            })->orWhere('boundary_key', 'registry');
        $snapshot = (clone $query)->pluck('version', 'subject_key')->all();

        /** @var array<string, mixed> $configuration */
        $configuration = $database->getConfig();
        $primary = $this->primaries[$database] ??= $this->connections->make($configuration, $database->getName());
        $committed = $primary->query()->fromSub($query, 'access_committed_epochs')->useWritePdo()->pluck('version', 'subject_key');

        foreach ($committed as $subject => $version) {
            if ($version > ($snapshot[$subject] ?? 0)) {
                throw new PDOException('SQLSTATE[40001]: Serialization failure: resource authorization changed; retry the transaction.', 40001);
            }
        }
    }
}

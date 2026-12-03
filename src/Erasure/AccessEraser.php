<?php

declare(strict_types=1);

namespace Qiick\Access\Erasure;

use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use InvalidArgumentException;
use LogicException;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Events\SubjectErasedEvent;
use Qiick\Access\Principals\EloquentPrincipalDirectory;
use Qiick\Access\Resources\ResourceGrantPrivacyService;
use Qiick\Access\SuperAdminMutex;
use RuntimeException;
use Spatie\Permission\PermissionRegistrar;

/**
 * Erases the subject's access data on the users connection so the product can
 * commit the final user deletion in the same transaction.
 *
 * @api
 *
 * @phpstan-import-type StoreCounts from ErasureReport
 */
final class AccessEraser
{
    public const string DELETE = 'delete';

    public const string ANONYMISE = 'anonymise';

    public function __construct(
        private readonly EloquentPrincipalDirectory $principals,
        private readonly DatabaseManager $database,
        private readonly EffectivePermissionResolver $permissions,
        private readonly Dispatcher $events,
        private readonly RoleCatalogContract $roleCatalog,
        private readonly PermissionRegistrar $registrar,
    ) {}

    /**
     * @param  list<string>  $publicIds  the subject's principal and credential UUIDs
     * @param  list<string>  $identifiers  free-text markers supplied by the product
     *
     * @throws InvalidArgumentException when the erasure inputs are invalid
     */
    public function erase(
        string $userId,
        string $userPublicId,
        string $mode,
        array $publicIds = [],
        array $identifiers = [],
        ?string $organisationId = null,
        bool $dryRun = false,
    ): ErasureReport {
        if (! in_array($mode, [self::DELETE, self::ANONYMISE], true)) {
            throw new InvalidArgumentException('Invalid access erasure arguments.');
        }

        $subject = ErasureSubject::resolve('erasure', $userId, $userPublicId, $publicIds, $identifiers, $organisationId, $this->principals, $this->database);
        $connection = $subject->connection;
        $user = $subject->user;

        try {
            $stores = $connection->transaction(fn (): array => $this->eraseDatabaseStores($connection, $subject->key, $user->getMorphClass(), $subject->publicIds, $subject->organisationId, $dryRun));
        } catch (QueryException) {
            // Laravel includes SQL bindings in QueryException messages.
            throw new RuntimeException('Access erasure database operation failed.');
        }

        $stores['cache:resolver'] = $this->counts(deleted: $this->permissions->cachedVerdictCount($user));
        $report = new ErasureReport('qiick/laravel-access', $mode, $dryRun, $stores);

        if (! $dryRun) {
            $connection->afterCommit(function () use ($user, $report): void {
                $this->permissions->forget($user);
                $this->events->dispatch(new SubjectErasedEvent($report));
            });
        }

        return $report;
    }

    /**
     * @param  list<string>  $publicIds
     * @return array<string, StoreCounts>
     */
    private function eraseDatabaseStores(Connection $connection, int|string $userId, string $morphClass, array $publicIds, ?string $organisationId, bool $isDryRun): array
    {
        $schema = $connection->getSchemaBuilder();
        $hasResourceGrants = $schema->hasTable('resource_grants');
        $hasPrincipals = $schema->hasTable('principals');

        if (! $isDryRun && ($hasResourceGrants || ($hasPrincipals && $this->principals->shouldUseLifecycleMutex()))) {
            SuperAdminMutex::assertCommittedIsolation($connection);
            SuperAdminMutex::acquire($connection);
        }

        $resourceGrants = $hasResourceGrants
            ? (new ResourceGrantPrivacyService($this->principals))->erase($connection, $userId, $organisationId, $isDryRun)
            : null;
        $principals = $hasPrincipals
            ? $this->principals->erasePrincipals($userId, $publicIds, $organisationId, $isDryRun)
            : ['anonymised' => 0, 'tombstones' => 0];
        $stores = [
            'principals' => $this->counts(anonymised: $principals['anonymised'], kept: $principals['tombstones']),
            'cleartext:principals.id' => $this->counts(kept: $principals['tombstones']),
            'user_group_user' => $this->counts(),
        ];

        if ($resourceGrants !== null) {
            $stores['resource_grants'] = $this->counts(deleted: $resourceGrants['deleted'], anonymised: $resourceGrants['anonymised']);
            $stores['resource_grant_terms'] = $this->counts(deleted: $resourceGrants['terms']);
        }

        if ($schema->hasTable('user_group_user')) {
            $inScope = static fn (Builder $query): Builder => $organisationId === null ? $query : $query->whereIn('user_group_id', $connection->table('user_groups')
                ->where('organisation_id', $organisationId)->where('is_instance', false)->select('id'));
            $memberships = $inScope($connection->table('user_group_user')->where('user_id', $userId));
            // Other members' grants keep the membership and forget the grantor;
            // the subject's own rows are deleted below, so a dry run counts them once.
            $grants = $inScope($connection->table('user_group_user')->where('granted_by', $userId)->where('user_id', '!=', $userId));

            // The membership is only a link with a required subject foreign key.
            $stores['user_group_user'] = $this->counts(
                deleted: $isDryRun ? $memberships->count() : $memberships->delete(),
                anonymised: $isDryRun ? $grants->count() : $grants->update(['granted_by' => null]),
            );
        }

        $morphKey = config()->string('permission.column_names.model_morph_key');
        $teamKey = config()->string('permission.column_names.team_foreign_key');
        $hasTeams = config()->boolean('permission.teams');

        foreach (['model_has_roles', 'model_has_permissions'] as $pivot) {
            $table = config()->string("permission.table_names.{$pivot}");
            $stores[$table] = $this->counts();

            if (! $schema->hasTable($table)) {
                continue;
            }

            $grants = $connection->table($table)->where('model_type', $morphClass)->where($morphKey, $userId);

            if ($organisationId !== null) {
                if (! $hasTeams) {
                    $stores[$table] = $this->counts(kept: $grants->count(), reason: 'outside_organisation_scope');

                    continue;
                }

                $grants->where($teamKey, $organisationId);

                if ($pivot === 'model_has_roles') {
                    $grants->whereNotIn($this->registrar->pivotRole, $this->instanceSuperAdminRoles($connection, $teamKey));
                }
            }

            // Spatie uses the subject columns in its primary key. An unlink
            // removes the grant in both modes and preserves the role/permission.
            $stores[$table] = $this->counts(deleted: $isDryRun ? $grants->count() : $grants->delete());
        }

        return $stores;
    }

    /** C30 treats a global super-admin role as instance-wide even when its pivot carries a team. */
    private function instanceSuperAdminRoles(Connection $connection, string $teamKey): Builder
    {
        $roleClass = $this->registrar->getRoleClass();

        if (! is_a($roleClass, Model::class, true)) {
            throw new LogicException('Access erasure requires an Eloquent role model.');
        }

        $role = new $roleClass;

        return $connection->table($role->getTable())->select($role->getKeyName())
            ->whereNull($teamKey)->where('name', $this->roleCatalog->superAdminRoleName());
    }

    /** @return StoreCounts */
    private function counts(int $deleted = 0, int $anonymised = 0, int $kept = 0, string $reason = 'legal_obligation'): array
    {
        return ['deleted' => $deleted, 'anonymised' => $anonymised, 'kept' => $kept, 'reason' => $kept > 0 ? $reason : null];
    }
}

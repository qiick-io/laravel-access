<?php

declare(strict_types=1);

namespace Qiick\Access\Export;

use Carbon\CarbonImmutable;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use InvalidArgumentException;
use LogicException;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Erasure\ErasureSubject;
use Qiick\Access\Principals\EloquentPrincipalDirectory;
use Qiick\Access\Resources\ResourceGrantPrivacyService;
use Spatie\Permission\PermissionRegistrar;

/**
 * GDPR Art. 15 / 20 export of one person's data held by this package (fleet
 * F37). It reads exactly the stores {@see AccessEraser} writes, with the same
 * selection and organisation scope, and writes nothing: principals,
 * user_group_user, and Spatie's model_has_roles / model_has_permissions under
 * their configured names. The eraser's cleartext and cache entries are
 * views of these rows, not stores of their own.
 *
 * Every store is `observed`: roles, groups and principals are assigned by
 * administrators and the product, not provided by the person. Records that
 * belong to the person (their principals, the ones they own, their
 * memberships and grants) are exported in full; records they only acted on
 * for someone else (a principal they created, a membership they granted) are
 * references: public id, what they did, when, never another person's data.
 * No store holds a secret. Dates are RFC 3339 UTC.
 *
 * @api
 *
 * @phpstan-type ExportedRow array<string, scalar|null>
 * @phpstan-type ExportedStore array{basis: 'provided'|'observed', rows: list<ExportedRow>}
 */
final class AccessExporter
{
    public function __construct(
        private readonly EloquentPrincipalDirectory $principals,
        private readonly DatabaseManager $database,
        private readonly RoleCatalogContract $roleCatalog,
        private readonly PermissionRegistrar $registrar,
    ) {}

    /**
     * @param  list<string>  $publicIds  the subject's principal and credential UUIDs, checked like the
     *                                   eraser's; they never make a record the person's: ownership
     *                                   comes from the stored user link only
     * @return array<string, ExportedStore>
     *
     * @throws InvalidArgumentException when the inputs are invalid
     * @throws LogicException when the stores are not on the default connection
     */
    public function export(string $userId, string $userPublicId, array $publicIds = [], ?string $organisationId = null): array
    {
        $subject = ErasureSubject::resolve('export', $userId, $userPublicId, $publicIds, [], $organisationId, $this->principals, $this->database);
        $schema = $subject->connection->getSchemaBuilder();
        $stores = [
            'principals' => $this->observed($schema->hasTable('principals')
                ? $this->principals->exportPrincipals($subject->key, $subject->organisationId)
                : []),
            'user_group_user' => $this->observed($schema->hasTable('user_group_user') ? $this->memberships($subject) : []),
        ];

        if ($schema->hasTable('resource_grants')) {
            $stores['resource_grants'] = $this->observed((new ResourceGrantPrivacyService($this->principals))
                ->export($subject->connection, $subject->key, $subject->organisationId));
        }

        foreach (['model_has_roles' => 'roles', 'model_has_permissions' => 'permissions'] as $pivot => $grantedTable) {
            $table = config()->string("permission.table_names.{$pivot}");
            $stores[$table] = $this->observed($schema->hasTable($table) ? $this->directGrants($subject, $table, $pivot, $grantedTable) : []);
        }

        return $stores;
    }

    /**
     * The person's memberships, and the memberships they granted to others:
     * for those only a reference (the group's public id and when), never the
     * other member or the group's own data.
     *
     * @return list<ExportedRow>
     */
    private function memberships(ErasureSubject $subject): array
    {
        $memberships = $this->inOrganisation($subject, $this->membershipQuery($subject->connection)->where('user_group_user.user_id', $subject->key))
            ->get(['user_groups.public_id as group_public_id', 'user_groups.name as group_name', 'user_groups.organisation_id', 'user_group_user.source', 'user_group_user.starts_at', 'user_group_user.expires_at', 'user_group_user.created_at']);
        $grants = $this->inOrganisation($subject, $this->membershipQuery($subject->connection)->where('user_group_user.granted_by', $subject->key)->where('user_group_user.user_id', '!=', $subject->key))
            ->get(['user_groups.public_id as group_public_id', 'user_group_user.created_at']);
        $rows = [];

        foreach ($memberships as $membership) {
            $rows[] = ['relation' => 'member', ...$this->exportedRow($membership)];
        }

        foreach ($grants as $grant) {
            $rows[] = ['relation' => 'granted_by', ...$this->exportedRow($grant)];
        }

        return $rows;
    }

    private function membershipQuery(Connection $connection): Builder
    {
        return $connection->table('user_group_user')
            ->join('user_groups', 'user_groups.id', '=', 'user_group_user.user_group_id')
            ->orderBy('user_groups.public_id');
    }

    /** The eraser's organisation scope: that organisation's groups, never an instance group. */
    private function inOrganisation(ErasureSubject $subject, Builder $query): Builder
    {
        return $subject->organisationId === null
            ? $query
            : $query->where('user_groups.organisation_id', $subject->organisationId)->where('user_groups.is_instance', false);
    }

    /**
     * Direct Spatie grants by role or permission name. Under an organisation
     * scope the eraser leaves the instance super-admin grant and, without
     * teams, every grant: the export leaves out the same rows.
     *
     * @return list<ExportedRow>
     */
    private function directGrants(ErasureSubject $subject, string $pivotTable, string $pivot, string $grantedTable): array
    {
        $teamKey = config()->string('permission.column_names.team_foreign_key');
        $morphKey = config()->string('permission.column_names.model_morph_key');
        $hasTeams = config()->boolean('permission.teams');

        if ($subject->organisationId !== null && ! $hasTeams) {
            return [];
        }

        $granted = $this->grantedModel($grantedTable);
        $grantedKey = $pivot === 'model_has_roles' ? $this->registrar->pivotRole : $this->registrar->pivotPermission;
        $query = $subject->connection->table($pivotTable)
            ->join($granted->getTable(), $granted->qualifyColumn($granted->getKeyName()), '=', "{$pivotTable}.{$grantedKey}")
            ->where("{$pivotTable}.model_type", $subject->user->getMorphClass())
            ->where("{$pivotTable}.{$morphKey}", $subject->key)
            ->orderBy($granted->qualifyColumn('name'));
        $columns = [$granted->qualifyColumn('name'), $granted->qualifyColumn('guard_name')];

        if ($hasTeams) {
            $columns[] = "{$pivotTable}.{$teamKey} as organisation_id";
        }

        if ($subject->organisationId !== null) {
            $query->where("{$pivotTable}.{$teamKey}", $subject->organisationId);

            if ($pivot === 'model_has_roles') {
                $query->where(fn (Builder $instanceRole) => $instanceRole
                    ->whereNotNull($granted->qualifyColumn($teamKey))
                    ->orWhere($granted->qualifyColumn('name'), '!=', $this->roleCatalog->superAdminRoleName()));
            }
        }

        $rows = [];

        foreach ($query->get($columns) as $grant) {
            $rows[] = $this->exportedRow($grant);
        }

        return $rows;
    }

    private function grantedModel(string $grantedTable): Model
    {
        $class = $grantedTable === 'roles' ? $this->registrar->getRoleClass() : $this->registrar->getPermissionClass();

        if (! is_a($class, Model::class, true)) {
            throw new LogicException('Access export requires Eloquent role and permission models.');
        }

        return new $class;
    }

    /**
     * Scalars as stored, with every *_at column as RFC 3339 UTC.
     *
     * @return ExportedRow
     */
    private function exportedRow(object $row): array
    {
        $exported = [];

        foreach (get_object_vars($row) as $column => $value) {
            $column = (string) $column;
            $exported[$column] = match (true) {
                $value === null => null,
                str_ends_with($column, '_at') && is_string($value) => CarbonImmutable::parse($value, 'UTC')->toIso8601ZuluString(),
                is_scalar($value) => $value,
                default => null,
            };
        }

        return $exported;
    }

    /**
     * @param  list<ExportedRow>  $rows
     * @return ExportedStore
     */
    private function observed(array $rows): array
    {
        return ['basis' => 'observed', 'rows' => $rows];
    }
}

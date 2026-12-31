<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\MigrationSettings;
use UnexpectedValueException;

/** Projects the database's private foreign keys into public integration identifiers.
 *
 * @internal
 */
final class ResourceGrantSnapshotService
{
    public static function subjectTable(GrantSubjectEnum $kind): ?string
    {
        return match ($kind) {
            GrantSubjectEnum::Group => 'user_groups',
            GrantSubjectEnum::Role => config()->string('permission.table_names.roles', 'roles'),
            default => null,
        };
    }

    public static function subject(Connection $database, GrantSubjectEnum $kind, mixed $key): string
    {
        $table = self::subjectTable($kind);
        $publicId = $table === null ? $key : $database->table($table)->where('id', $key)->value('public_id');

        if (! is_string($publicId)) {
            throw new UnexpectedValueException('The retained resource grant has no public subject.');
        }

        return $publicId;
    }

    /**
     * User attribution is nullable for trusted provisioning, anonymised rows
     * and applications whose user table has no fleet public ID column.
     */
    public static function userPublicId(Connection $database, mixed $key): ?string
    {
        if ($key === null) {
            return null;
        }

        $table = MigrationSettings::usersTable();
        $publicId = $database->getSchemaBuilder()->hasColumn($table, 'public_id')
            ? $database->table($table)->where('id', $key)->value('public_id')
            : null;

        return is_string($publicId) && Str::isUuid($publicId) ? $publicId : null;
    }

    /** @param array<array-key, mixed> $row
     * @return array<array-key, mixed>
     */
    public static function governance(Connection $database, array $row): array
    {
        /** @var string $subjectKind */
        $subjectKind = $row['subject_kind'];
        $kind = GrantSubjectEnum::from($subjectKind);
        $subject = self::subject($database, $kind, $row[$kind->column()]);
        $createdBy = self::userPublicId($database, $row['created_by'] ?? null);
        $revokedBy = self::userPublicId($database, $row['revoked_by'] ?? null);

        return [
            ...array_diff_key($row, array_flip(['id', 'principal_id', 'user_group_id', 'role_id', 'audience', 'created_by', 'revoked_by', 'is_live'])),
            'subject' => $subject,
            'created_by_public_id' => $createdBy,
            'revoked_by_public_id' => $revokedBy,
        ];
    }

    /**
     * Only authorization-relevant facts go to the restricted audit sink.
     * Public identifiers keep database keys out of audit records.
     *
     * @return array<string, mixed>
     */
    public static function group(UserGroup $group, (Model&Authenticatable)|null $member, bool $isProvisioning): array
    {
        $roles = $group->roles();
        $roleId = $roles->getRelated()->qualifyColumn('public_id');
        $membership = $member === null ? null : $group->getConnection()->table('user_group_user')
            ->where('user_group_id', $group->getKey())->where('user_id', $member->getKey())->first(['starts_at', 'expires_at']);

        return [
            'public_id' => $group->getAttribute('public_id'),
            'organisation_id' => $group->organisation_id,
            'is_deleted' => $group->trashed(),
            'role_public_ids' => $roles->orderBy($roleId)->pluck($roleId)->all(),
            'member_public_id' => self::userPublicId($group->getConnection(), $member?->getKey()),
            'membership' => $membership === null ? null : (array) $membership,
            'is_provisioning' => $isProvisioning,
        ];
    }
}

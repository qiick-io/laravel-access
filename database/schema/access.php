<?php

declare(strict_types=1);

use Illuminate\Database\MySqlConnection;
use Qiick\Access\Laravel\MigrationSettings;
use Qiick\Access\StepUp\StepUpStoreService;

// Current package-managed schema. Product extensions may add columns and indexes.
$usersTable = MigrationSettings::usersTable();
$rolesTable = config('permission.table_names.roles', 'roles');
$rolesTable = is_string($rolesTable) && $rolesTable !== '' ? $rolesTable : 'roles';

$contracts = [
    'access_locks' => [
        'required' => ['name', 'version'],
        'primary' => ['name'],
    ],
    'user_groups' => [
        'required' => ['id', 'public_id', 'name', 'is_instance'],
        'nullable' => ['description', 'metadata', 'organisation_id', 'source', 'source_connection_public_id', 'external_id', 'created_at', 'updated_at', 'deleted_at'],
        'generated' => ['organisation_key', 'source_connection_key', 'deletion_key'],
        'primary' => ['id'],
        'unique' => [
            ['public_id'],
            ['organisation_key', 'name', 'deletion_key'],
            ['organisation_key', 'source', 'source_connection_key', 'external_id', 'deletion_key'],
        ],
        'indexes' => [['organisation_id']],
        'dates' => ['created_at', 'updated_at', 'deleted_at'],
        'caseExact' => ['source', 'external_id'],
        'strings' => ['source' => 96],
    ],
    'user_group_user' => [
        'required' => ['user_group_id', 'user_id'],
        'nullable' => ['starts_at', 'expires_at', 'source', 'granted_by', 'created_at', 'updated_at'],
        'primary' => ['user_group_id', 'user_id'],
        'indexes' => [['expires_at'], ['granted_by'], ['user_id']],
        'foreignKeys' => [
            'user_group_id' => ['user_groups', 'cascade'],
            'user_id' => [$usersTable, 'cascade'],
            'granted_by' => [$usersTable, 'set null'],
        ],
        'dates' => ['starts_at', 'expires_at', 'created_at', 'updated_at'],
        'caseExact' => ['source'],
        'strings' => ['source' => 96],
    ],
    'user_group_role' => [
        'required' => ['user_group_id', 'role_id'],
        'nullable' => ['created_at', 'updated_at'],
        'primary' => ['user_group_id', 'role_id'],
        'indexes' => [['role_id']],
        'foreignKeys' => [
            'user_group_id' => ['user_groups', 'cascade'],
            'role_id' => [$rolesTable, 'cascade'],
        ],
        'dates' => ['created_at', 'updated_at'],
    ],
    'principals' => [
        'required' => ['id', 'type', 'name'],
        'nullable' => [
            'user_id', 'organisation_id', 'owner_principal_id', 'created_by', 'expires_at', 'deactivated_at', 'deactivation_reason',
            'source', 'source_connection_public_id', 'external_id', 'metadata', 'created_at', 'updated_at', 'instance_type',
        ],
        'generated' => ['organisation_key', 'source_connection_key', 'instance_type'],
        'primary' => ['id'],
        'unique' => [
            ['organisation_key', 'user_id'],
            ['organisation_key', 'source', 'source_connection_key', 'external_id'],
            ...(MigrationSettings::isOrganisationRequired() ? [['instance_type']] : []),
        ],
        'indexes' => [['user_id'], ['organisation_id'], ['owner_principal_id'], ['created_by'], ['expires_at'], ['deactivated_at'], ['organisation_id', 'type']],
        'foreignKeys' => [
            'user_id' => [$usersTable, 'restrict'],
            'created_by' => [$usersTable, 'set null'],
            'owner_principal_id' => ['principals', 'restrict'],
        ],
        'dates' => ['expires_at', 'deactivated_at', 'created_at', 'updated_at'],
        'caseExact' => ['source', 'external_id'],
        'strings' => ['source' => 96],
    ],
    'resource_grants' => [
        'required' => [
            'id', 'public_id', 'subject_kind', 'resource_type', 'scope_kind', 'action_kind', 'action_key', 'action_version',
            'effect', 'schema_version', 'constraints', 'term_count', 'predicate_digest', 'source', 'created_at', 'updated_at',
        ],
        'nullable' => [
            'organisation_id', 'principal_id', 'user_group_id', 'role_id', 'audience', 'scope_public_id', 'starts_at', 'expires_at',
            'revoked_at', 'source_public_id', 'source_slot', 'source_revision', 'created_by', 'revoked_by', 'revocation_reason', 'metadata',
        ],
        'primary' => ['id'],
        'unique' => [['public_id'], ['source', 'source_public_id', 'source_slot', 'source_revision']],
        'indexes' => [
            ['organisation_id'], ['expires_at'], ['created_by'], ['revoked_by'],
            ['organisation_id', 'resource_type', 'scope_kind', 'scope_public_id'],
            ['effect', 'organisation_id', 'resource_type', 'revoked_at', 'action_key'],
            ...array_map(
                static fn (string $subject): array => [$subject, 'organisation_id', 'resource_type', 'revoked_at', 'action_key', 'action_version', 'expires_at'],
                ['principal_id', 'user_group_id', 'role_id', 'audience'],
            ),
        ],
        'foreignKeys' => [
            'principal_id' => ['principals', 'restrict'],
            'user_group_id' => ['user_groups', 'restrict'],
            'role_id' => [$rolesTable, 'restrict'],
            'created_by' => [$usersTable, 'restrict'],
            'revoked_by' => [$usersTable, 'restrict'],
        ],
        'dates' => ['starts_at', 'expires_at', 'revoked_at', 'created_at', 'updated_at'],
        'caseExact' => ['source', 'predicate_digest', 'effect'],
        'strings' => ['source' => 96, 'predicate_digest' => 512, 'effect' => 96],
    ],
    'resource_grant_terms' => [
        'required' => ['grant_id', 'branch', 'requirement', 'position', 'constraint_name', 'constraint_version', 'operator', 'operand_type'],
        'nullable' => ['value_text', 'value_uuid', 'value_integer', 'value_decimal', 'value_boolean', 'value_datetime'],
        'primary' => ['grant_id', 'branch', 'requirement', 'position'],
        'indexes' => [
            ['constraint_name', 'constraint_version', 'operator', 'value_text'],
            ['constraint_name', 'constraint_version', 'operator', 'value_uuid'],
        ],
        'foreignKeys' => ['grant_id' => ['resource_grants', 'cascade']],
        'dates' => ['value_datetime'],
    ],
    'resource_grant_source_slots' => [
        'required' => ['source', 'source_public_id', 'source_slot', 'highest_applied_revision'],
        'primary' => ['source', 'source_public_id', 'source_slot'],
    ],
    'resource_grant_registry' => [
        'required' => ['id', 'revision'],
        'primary' => ['id'],
    ],
    'resource_grant_epochs' => [
        'required' => ['boundary_key', 'subject_key', 'version'],
        'primary' => ['boundary_key', 'subject_key'],
        'caseExact' => ['subject_key'],
        'strings' => ['subject_key' => 512],
    ],
];

$driver = $connection->getDriverName();
$caseExactCollation = $connection instanceof MySqlConnection
    ? ($connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin')
    : ($driver === 'pgsql' ? 'C' : null);

if ($hasGroupMigrations) {
    $contracts['user_groups']['constraint'] = 'user_groups_instance_org_xor';
}

if ($hasPrincipalMigration && MigrationSettings::isOrganisationRequired()) {
    $contracts['principals']['constraint'] = 'principals_organisation_rule';
}

if ($hasResourceGrants) {
    $contracts[$rolesTable] = ['required' => ['public_id'], 'unique' => [['public_id']]];
    $contracts['resource_grants']['constraint'] = 'access_grant_row_shape';

    if ($connection instanceof MySqlConnection) {
        $contracts['resource_grants']['generated'] = ['is_live'];
    }

    if ($driver === 'pgsql') {
        $contracts['resource_grants']['namedIndexes'] = [
            'access_grant_principal_id_active', 'access_grant_user_group_id_active',
            'access_grant_role_id_active', 'access_grant_audience_active',
        ];
    }
} else {
    unset($contracts['resource_grants'], $contracts['resource_grant_terms'], $contracts['resource_grant_source_slots'],
        $contracts['resource_grant_registry'], $contracts['resource_grant_epochs']);
}

if (config('access.step_up.enabled') === true) {
    $contracts[StepUpStoreService::TABLE] = [
        'required' => ['account_key', 'payload'],
        'nullable' => ['expires_at'],
        'primary' => ['account_key'],
        'indexes' => [['expires_at']],
        'dates' => ['expires_at'],
        'strings' => ['account_key' => 64],
    ];
}

if (! $hasGroupMigrations && ! $hasResourceGrants) {
    unset($contracts['user_groups'], $contracts['user_group_user'], $contracts['user_group_role']);
}

if (! $hasPrincipalMigration && ! $hasResourceGrants) {
    unset($contracts['principals']);
}

foreach ($contracts as &$contract) {
    $contract['nullability'] = [
        ...array_fill_keys($contract['required'], false),
        // Laravel omits NOT NULL on generated columns on SQLite and MySQL.
        ...array_fill_keys($contract['generated'] ?? [], $driver !== 'pgsql'),
        ...array_fill_keys($contract['nullable'] ?? [], true),
    ];
    $contract['attributes'] = array_fill_keys($contract['generated'] ?? [], ['generation' => 'stored']);

    if ($caseExactCollation !== null) {
        $contract['attributes'] += array_fill_keys($contract['caseExact'] ?? [], ['collation' => $caseExactCollation]);
    }

    $dateTimeType = $driver === 'pgsql' ? 'timestamp' : 'datetime';
    $contract['attributes'] += array_fill_keys($contract['dates'] ?? [], ['type_name' => $dateTimeType]);

    foreach ($contract['strings'] ?? [] as $column => $length) {
        // SQLite does not retain or enforce a varchar width.
        $contract['attributes'][$column]['type'] = match ($driver) {
            'sqlite' => 'varchar',
            'pgsql' => "character varying({$length})",
            default => "varchar({$length})",
        };
    }
}
unset($contract);

return $contracts;

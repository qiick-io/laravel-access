<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Laravel\MigrationSettings;

/**
 * Keeps portable, indexed predicate operands beside the canonical grant envelope.
 * The effect vocabulary lives in PHP so new values need no schema change.
 */
return new class extends Migration
{
    private const int EFFECT_LENGTH = 96;

    private const string ROLE_PUBLIC_ID = 'public_id';

    public function up(): void
    {
        $schema = Schema::getFacadeRoot();
        $connection = $schema->getConnection();
        $driver = $connection->getDriverName();
        $collation = match ($driver) {
            'mysql', 'mariadb' => $connection instanceof MySqlConnection && $connection->isMaria()
                ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
            'pgsql' => 'C',
            'sqlite' => 'BINARY',
            default => throw new LogicException('Unsupported resource grant database driver.'),
        };
        $roles = config()->string('permission.table_names.roles', 'roles');
        $users = MigrationSettings::usersTable();

        if (! $schema->hasColumn($roles, self::ROLE_PUBLIC_ID)) {
            $schema->table($roles, static function (Blueprint $table): void {
                $table->uuid(self::ROLE_PUBLIC_ID)->nullable()->unique('access_roles_public_id_unique');
            });
        }

        $connection->table($roles)->whereNull(self::ROLE_PUBLIC_ID)->lazyById()->each(
            static function (object $role) use ($connection, $roles): void {
                $connection->table($roles)->where('id', $role->id)->whereNull(self::ROLE_PUBLIC_ID)
                    ->update([self::ROLE_PUBLIC_ID => (string) Str::uuid7()]);
            },
        );
        $schema->table($roles, static function (Blueprint $table): void {
            $table->uuid(self::ROLE_PUBLIC_ID)->nullable(false)->change();
        });

        $schema->create('resource_grants', static function (Blueprint $table) use ($roles, $users, $collation, $driver): void {
            $table->id();
            $table->uuid('public_id')->unique();
            $table->uuid('organisation_id')->nullable()->index();
            $table->string('subject_kind', 16)->collation($collation);
            $table->foreignUuid('principal_id')->nullable()->constrained('principals')->restrictOnDelete();
            $table->foreignId('user_group_id')->nullable()->constrained()->restrictOnDelete();
            $table->foreignId('role_id')->nullable()->constrained($roles)->restrictOnDelete();
            $table->string('audience', 96)->collation($collation)->nullable();
            $table->string('resource_type', 96)->collation($collation);
            $table->string('scope_kind', 96)->collation($collation);
            $table->uuid('scope_public_id')->nullable();
            $table->string('action_kind', 12)->collation($collation);
            $table->string('action_key', 96)->collation($collation);
            $table->unsignedSmallInteger('action_version');
            $table->string('effect', self::EFFECT_LENGTH)->collation($collation);
            $table->unsignedSmallInteger('schema_version')->default(1);
            $table->json('constraints');
            $table->unsignedSmallInteger('term_count');
            $table->string('predicate_digest', 512)->collation($collation);
            $table->dateTime('starts_at')->nullable();
            $table->dateTime('expires_at')->nullable()->index();
            $table->dateTime('revoked_at')->nullable();
            $table->string('source', 96)->collation($collation);
            $table->uuid('source_public_id')->nullable();
            // PostgreSQL has no unsigned smallint. Preserve the full registered slot range.
            $table->unsignedInteger('source_slot')->nullable();
            $table->unsignedBigInteger('source_revision')->nullable();
            $table->foreignId('created_by')->nullable()->index()->constrained($users)->restrictOnDelete();
            $table->foreignId('revoked_by')->nullable()->index()->constrained($users)->restrictOnDelete();
            $table->string('revocation_reason', 96)->nullable()->collation($collation);
            $table->json('metadata')->nullable();
            $table->dateTime('created_at');
            $table->dateTime('updated_at');
            $table->unique(['source', 'source_public_id', 'source_slot', 'source_revision'], 'access_grant_source_revision');
            $table->index(['organisation_id', 'resource_type', 'scope_kind', 'scope_public_id'], 'access_grant_scope_lookup');
            $table->index(['effect', 'organisation_id', 'resource_type', 'revoked_at', 'action_key'], 'access_grant_effect_lookup');

            if (in_array($driver, ['mysql', 'mariadb'], true)) {
                $table->boolean('is_live')->storedAs('revoked_at IS NULL');
            }

            foreach (['principal_id', 'user_group_id', 'role_id', 'audience'] as $subject) {
                $table->index([$subject, 'organisation_id', 'resource_type', 'revoked_at', 'action_key', 'action_version', 'expires_at'], "access_grant_{$subject}_lookup");
            }
        });
        $this->constrainGrantShape($connection, $driver);

        $schema->create('resource_grant_terms', static function (Blueprint $table) use ($collation): void {
            $table->foreignId('grant_id')->constrained('resource_grants')->cascadeOnDelete();
            $table->unsignedSmallInteger('branch');
            $table->unsignedSmallInteger('requirement');
            $table->unsignedSmallInteger('position');
            $table->string('constraint_name', 96)->collation($collation);
            $table->unsignedInteger('constraint_version');
            $table->string('operator', 24)->collation($collation);
            $table->string('operand_type', 12)->collation($collation);
            $table->string('value_text', 512)->nullable()->collation($collation);
            $table->uuid('value_uuid')->nullable();
            $table->bigInteger('value_integer')->nullable();
            $table->decimal('value_decimal', 24, 8)->nullable();
            $table->boolean('value_boolean')->nullable();
            $table->dateTime('value_datetime')->nullable();
            $table->primary(['grant_id', 'branch', 'requirement', 'position'], 'access_grant_term_key');
            $table->index(['constraint_name', 'constraint_version', 'operator', 'value_text'], 'access_grant_term_text');
            $table->index(['constraint_name', 'constraint_version', 'operator', 'value_uuid'], 'access_grant_term_uuid');
        });
        $schema->create('resource_grant_source_slots', static function (Blueprint $table) use ($collation): void {
            $table->string('source', 96)->collation($collation);
            $table->uuid('source_public_id');
            $table->unsignedInteger('source_slot');
            $table->unsignedBigInteger('highest_applied_revision');
            $table->primary(['source', 'source_public_id', 'source_slot'], 'access_grant_source_slot_key');
        });
        $schema->create('resource_grant_epochs', static function (Blueprint $table) use ($collation): void {
            $table->string('boundary_key', 36)->collation($collation);
            $table->string('subject_key', 512)->collation($collation);
            $table->unsignedBigInteger('version')->default(0);
            $table->primary(['boundary_key', 'subject_key'], 'access_grant_epoch_key');
        });

        $schema->create('resource_grant_registry', static function (Blueprint $table): void {
            $table->unsignedSmallInteger('id')->primary();
            $table->unsignedBigInteger('revision');
        });
        $connection->table('resource_grant_registry')->insert(['id' => 1, 'revision' => 1]);
    }

    /**
     * SQLite cannot add a CHECK after table creation. Equivalent INSERT and
     * UPDATE triggers cover the same invalid rows, including NULL witnesses.
     */
    private function constrainGrantShape(Connection $connection, string $driver): void
    {
        $subjectColumns = ['principal' => 'principal_id', 'group' => 'user_group_id', 'role' => 'role_id', 'audience' => 'audience'];
        $branches = [];

        foreach ($subjectColumns as $kind => $column) {
            $otherColumns = array_diff($subjectColumns, [$column]);
            $branches[] = "(subject_kind = '{$kind}' AND {$column} IS NOT NULL AND "
                .implode(' AND ', array_map(static fn (string $other): string => "{$other} IS NULL", $otherColumns)).')';
        }

        $predicate = '('.implode(' OR ', $branches).") AND ((scope_kind = 'boundary' AND scope_public_id IS NULL) OR (scope_kind <> 'boundary' AND scope_public_id IS NOT NULL))"
            ." AND ((source = 'manual' AND source_public_id IS NULL AND source_slot IS NULL AND source_revision IS NULL) OR (source <> 'manual' AND source_public_id IS NOT NULL AND source_slot IS NOT NULL AND source_revision IS NOT NULL))"
            ." AND (action_kind IN ('single', 'bundle')) AND (starts_at IS NULL OR expires_at IS NULL OR starts_at < expires_at)";

        // The new name distinguishes this shape from the beta's effect-restricting constraint.
        if ($driver === 'sqlite') {
            $sqlitePredicate = preg_replace('/\b(subject_kind|principal_id|user_group_id|role_id|audience|scope_kind|scope_public_id|source|source_public_id|source_slot|source_revision|action_kind|starts_at|expires_at)\b/', 'NEW.$1', $predicate);
            // String literals 'role' and 'group' do not overlap column names.
            $sqlitePredicate = str_replace("'NEW.audience'", "'audience'", (string) $sqlitePredicate);

            foreach (['INSERT', 'UPDATE'] as $event) {
                $connection->statement("CREATE TRIGGER access_grant_row_shape_{$event} BEFORE {$event} ON resource_grants WHEN NOT ({$sqlitePredicate}) BEGIN SELECT RAISE(ABORT, 'Invalid resource grant shape'); END");
            }

            return;
        }

        $connection->statement("ALTER TABLE resource_grants ADD CONSTRAINT access_grant_row_shape CHECK ({$predicate})");

        if ($driver === 'pgsql') {
            foreach ($subjectColumns as $column) {
                $connection->statement("CREATE INDEX access_grant_{$column}_active ON resource_grants ({$column}, organisation_id, resource_type, action_key, action_version, expires_at) WHERE revoked_at IS NULL");
            }
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('resource_grant_registry');
        Schema::dropIfExists('resource_grant_epochs');
        Schema::dropIfExists('resource_grant_terms');
        Schema::dropIfExists('resource_grant_source_slots');
        Schema::dropIfExists('resource_grants');
        // Keep stable IDs already issued for roles across application rollback.
    }
};

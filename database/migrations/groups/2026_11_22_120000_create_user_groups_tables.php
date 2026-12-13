<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Laravel\AccessSchema;
use Qiick\Access\Laravel\MigrationSettings;

/*
 * Package-owned group tables (standards A12 / decision 2026-11-22, Q5).
 * Names are fixed: user_groups, user_group_user, user_group_role — never
 * configurable. Spatie's tables stay Spatie's; this migration never creates
 * or alters them. role_id references permission.table_names.roles
 * (default "roles"). user_id references access.users_table or the auth
 * users provider model table (default "users"). The base UserGroup model
 * generates user_groups.public_id as UUID v7.
 *
 * organisation_id (nullable uuid) scopes a group to one organisation;
 * is_instance marks the instance-level super-admin group (organisation_id
 * must be NULL). Externa 1.x leaves both unused (false / null).
 *
 * A name is unique within its organisation, and among the groups without one
 * (AC-a): organisation_key is the organisation id, or '' without one, so the
 * unique index also refuses two organisation-less groups of the same name,
 * which a NULL organisation_id would let through on every engine.
 *
 * Groups and memberships an identity provider manages (SCIM 2.0 "externalId",
 * RFC 7643 §3.1, and later an OIDC groups claim sync) carry a `source`; null
 * means local, today's behaviour. user_groups.external_id is the provider's
 * identifier, unique per source connection within an organisation. A null
 * connection uses a shared default slot, so old single-connection groups
 * still enforce uniqueness. The identifier is case-exact as RFC 7643 defines
 * it, so MySQL / MariaDB store it
 * with a NO PAD binary collation: utf8mb4_bin pads, so 'abc' and 'abc '
 * would collide there but not on SQLite or PostgreSQL. user_group_user.granted_by names the user who
 * granted the membership; it is nulled on user deletion and by erasure, so
 * the membership itself survives its grantor.
 *
 * Soft deletes do not reserve a name or an external_id: deletion_key is ''
 * while a group is active and its public_id once deleted, and both unique
 * keys end with it. An admin can reuse a deleted group's name, and an
 * identity provider sync can create a group again after a soft delete.
 * public_id, not id: MySQL refuses an AUTO_INCREMENT column in a generated one.
 *
 * The pivots key on their pair with a primary key, not a unique index:
 * managed MySQL (sql_require_primary_key) refuses a table without one.
 *
 * Every date column is DATETIME, not TIMESTAMP: MySQL's TIMESTAMP ends on
 * 2038-01-19, and these tables are frozen at 1.0 (pre-freeze decision 2026-11-30).
 */
return new class extends Migration
{
    public function up(): void
    {
        $rolesTable = config('permission.table_names.roles', 'roles');
        $rolesTable = is_string($rolesTable) && $rolesTable !== '' ? $rolesTable : 'roles';
        $usersTable = MigrationSettings::usersTable();
        $connection = Schema::getConnection();
        $driver = $connection->getDriverName();
        $isMaria = $connection instanceof MySqlConnection && $connection->isMaria();
        // Text on every engine, as for principals: MariaDB's uuid type refuses ''.
        // Trim CHAR padding so MariaDB also accepts the stored expression with the mysql driver.
        $uuidAsText = static fn (string $column): string => match (true) {
            $isMaria => "RTRIM({$column})",
            $driver === 'pgsql' => "{$column}::text",
            $driver === 'mysql' => "CAST({$column} AS CHAR(36))",
            default => $column,
        };
        $caseExactCollation = match (true) {
            // isMaria() reads the server, also behind the mysql driver.
            $connection instanceof MySqlConnection => $isMaria ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
            $driver === 'pgsql' => 'C',
            $driver === 'sqlite' => 'BINARY',
            default => null,
        };

        Schema::create('user_groups', function (Blueprint $table) use ($uuidAsText, $caseExactCollation): void {
            $table->id();
            $table->uuid('public_id')->unique();
            $table->string('name');
            $table->text('description')->nullable();
            $table->json('metadata')->nullable();
            $table->uuid('organisation_id')->nullable()->index();
            $table->boolean('is_instance')->default(false);
            $table->string('source', 96)->collation($caseExactCollation)->nullable();
            $table->uuid('source_connection_public_id')->nullable();
            $table->string('external_id')->nullable()->collation($caseExactCollation);
            $table->datetimes();
            $table->softDeletesDatetime();
            $table->string('organisation_key', 36)->storedAs("COALESCE({$uuidAsText('organisation_id')}, '')");
            $table->string('source_connection_key', 36)->storedAs("COALESCE({$uuidAsText('source_connection_public_id')}, '')");
            $table->string('deletion_key', 36)->storedAs("CASE WHEN deleted_at IS NULL THEN '' ELSE {$uuidAsText('public_id')} END");

            $table->unique(['organisation_key', 'name', 'deletion_key'], 'user_groups_organisation_name_unique');
            $table->unique(['organisation_key', 'source', 'source_connection_key', 'external_id', 'deletion_key'], 'user_groups_organisation_source_external_unique');
        });

        // is_instance only with a NULL organisation (AC17 / C75).
        AccessSchema::ensureConstraints();

        Schema::create('user_group_user', function (Blueprint $table) use ($usersTable, $caseExactCollation): void {
            $table->foreignId('user_group_id')->constrained('user_groups')->cascadeOnDelete();
            $table->foreignId('user_id')->constrained($usersTable)->cascadeOnDelete();
            $table->dateTime('starts_at')->nullable();
            $table->dateTime('expires_at')->nullable()->index();
            $table->string('source', 96)->collation($caseExactCollation)->nullable();
            $table->foreignId('granted_by')->nullable()->index()->constrained($usersTable)->nullOnDelete();
            $table->datetimes();

            $table->primary(['user_group_id', 'user_id']);
            $table->index('user_id');
        });

        Schema::create('user_group_role', function (Blueprint $table) use ($rolesTable): void {
            $table->foreignId('user_group_id')->constrained('user_groups')->cascadeOnDelete();
            $table->unsignedBigInteger('role_id');
            $table->datetimes();

            $table->primary(['user_group_id', 'role_id']);
            $table->index('role_id');

            $table->foreign('role_id')
                ->references('id')
                ->on($rolesTable)
                ->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('user_group_role');
        Schema::dropIfExists('user_group_user');
        Schema::dropIfExists('user_groups');
    }
};

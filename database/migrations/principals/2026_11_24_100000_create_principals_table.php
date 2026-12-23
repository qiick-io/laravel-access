<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Laravel\AccessSchema;
use Qiick\Access\Laravel\MigrationSettings;

/*
 * Package-owned principals table (design §15.2 / §15.3). The table name is
 * fixed. user_id and created_by reference access.users_table or the auth users
 * provider model table (default "users"). organisation_id has no foreign key
 * here: the product adds it to its own organisations table, restrict on
 * delete (MySQL and MariaDB refuse CASCADE or SET NULL on a base column of a
 * stored generated column), then calls AccessSchema::ensureConstraints().
 * Products generate ids as UUID v7 in the model.
 *
 * user_id is ON DELETE RESTRICT (decision 2026-11-24): erasure is a job,
 * never a cascade, and PrincipalDirectory::eraseUser() unlinks the
 * principals before the user row goes. It also lets MySQL and MariaDB accept
 * user_id in the generated column and the CHECK below, which they refuse
 * next to an ON DELETE SET NULL foreign key.
 *
 * Two stored generated columns keep the rules free of NULL holes on every
 * engine (uniqueness never relies on NULL, core hardening):
 * - organisation_key is the organisation id or '' at instance level, so
 *   UNIQUE (organisation_key, user_id) allows one principal per user and
 *   organisation and one per user at instance level. Rows without a user
 *   (services, agents) are not limited;
 * - instance_type is the type of a row with neither organisation nor user,
 *   unique when organisations are required: instance principals are
 *   singletons.
 * Provisioned principals may carry a source name, connection UUID and
 * case-exact external identifier, unique within the organisation and
 * connection. A null connection uses the source's default slot.
 *
 * Every date column is DATETIME, not TIMESTAMP: MySQL's TIMESTAMP ends on
 * 2038-01-19 (pre-freeze decision 2026-11-30).
 *
 * When access.principals.organisation_required is true, AccessSchema adds the
 * organisation rule (a CHECK, triggers on SQLite). The config is read when
 * this migration runs.
 */
return new class extends Migration
{
    public function up(): void
    {
        $usersTable = MigrationSettings::usersTable();
        $isOrganisationRequired = MigrationSettings::isOrganisationRequired();
        // Validates the instance types before anything is created.
        MigrationSettings::instanceTypes();
        $connection = Schema::getConnection();
        $driver = $connection->getDriverName();
        $isMaria = $connection instanceof MySqlConnection && $connection->isMaria();
        // MariaDB's native uuid refuses '', and its CHAR columns can be padded under the mysql driver.
        $uuidAsText = static fn (string $column): string => match (true) {
            $isMaria => "RTRIM({$column})",
            $driver === 'pgsql' => "{$column}::text",
            $driver === 'mysql' => "CAST({$column} AS CHAR(36))",
            default => $column,
        };
        // NO PAD keeps both letter case and trailing spaces significant.
        $caseExactCollation = match (true) {
            $connection instanceof MySqlConnection => $isMaria ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
            $driver === 'pgsql' => 'C',
            $driver === 'sqlite' => 'BINARY',
            default => null,
        };

        Schema::create('principals', function (Blueprint $table) use ($usersTable, $isOrganisationRequired, $uuidAsText, $caseExactCollation): void {
            $table->uuid('id')->primary();
            $table->string('type', 32);
            $table->foreignId('user_id')->nullable()->index()->constrained($usersTable)->restrictOnDelete();
            $table->uuid('organisation_id')->nullable()->index();
            $table->uuid('owner_principal_id')->nullable()->index();
            $table->string('name');
            $table->foreignId('created_by')->nullable()->index()->constrained($usersTable)->nullOnDelete();
            $table->dateTime('expires_at')->nullable()->index();
            $table->dateTime('deactivated_at')->nullable()->index();
            $table->string('deactivation_reason', 32)->nullable();
            $table->string('source', 96)->collation($caseExactCollation)->nullable();
            $table->uuid('source_connection_public_id')->nullable();
            $table->string('external_id')->nullable()->collation($caseExactCollation);
            $table->json('metadata')->nullable();
            $table->datetimes();
            $table->string('organisation_key', 36)->storedAs("COALESCE({$uuidAsText('organisation_id')}, '')");
            $table->string('source_connection_key', 36)->storedAs("COALESCE({$uuidAsText('source_connection_public_id')}, '')");
            $table->string('instance_type', 32)->nullable()
                ->storedAs('CASE WHEN organisation_id IS NULL AND user_id IS NULL THEN type END');

            $table->index(['organisation_id', 'type']);
            $table->unique(['organisation_key', 'user_id'], 'principals_membership_unique');
            $table->unique(['organisation_key', 'source', 'source_connection_key', 'external_id'], 'principals_organisation_source_external_unique');

            if ($isOrganisationRequired) {
                $table->unique('instance_type', 'principals_instance_singleton');
            }
        });

        // After the create: PostgreSQL needs the primary key before a self-reference.
        Schema::table('principals', function (Blueprint $table): void {
            $table->foreign('owner_principal_id')->references('id')->on('principals')->restrictOnDelete();
        });

        AccessSchema::ensureConstraints();
    }

    public function down(): void
    {
        // SQLite checks restrictive self-references while dropping a populated
        // table. This explicit rollback drops the entire ownership relation.
        Schema::withoutForeignKeyConstraints(static fn () => Schema::dropIfExists('principals'));
    }
};

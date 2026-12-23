<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Schema;

/*
 * Sorts just before create_user_groups_tables, whose role foreign key needs
 * Spatie's roles table. Spatie names its published migration after the day of
 * publishing, so on a fresh install it would run last: PostgreSQL then stops
 * with "relation does not exist", and MySQL keeps three half-created tables
 * that also block the next run. This stops earlier, with the fix.
 *
 * It changes nothing. An installation that already has the group tables has
 * the roles table too, so an upgrade only records this file.
 */
return new class extends Migration
{
    public function up(): void
    {
        $connection = Schema::getConnection();

        // SQLite accepts a foreign key to a table created later in the same
        // run. A dry run (--pretend) answers every schema query with nothing.
        if ($connection->getDriverName() === 'sqlite' || $connection->pretending()) {
            return;
        }

        $rolesTable = config('permission.table_names.roles', 'roles');
        $rolesTable = is_string($rolesTable) && $rolesTable !== '' ? $rolesTable : 'roles';

        if (! Schema::hasTable($rolesTable)) {
            throw new RuntimeException(
                "The [{$rolesTable}] table must exist before the qiick/laravel-access group tables. Publish Spatie's migration with"
                .' `php artisan vendor:publish --tag=access-permission-migrations`, or, if it is already in database/migrations, rename it'
                .' to 2026_11_22_000000_create_permission_tables.php. Then run `php artisan migrate` again.',
            );
        }
    }

    public function down(): void
    {
        // Nothing was created.
    }
};

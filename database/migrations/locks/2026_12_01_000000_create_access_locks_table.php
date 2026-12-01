<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/*
 * Package-owned lock rows. The `super_admin` row is the one mutex every
 * super-admin write takes first (SuperAdminGuard, ExclusiveSuperAdmin::write())
 * and bumps: a write whose transaction snapshot predates another one sees a
 * different version than the locked row holds and fails as a retryable
 * serialization failure instead of counting stale super-admins. The table
 * lives on the users' connection, where those writes run.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('access_locks', function (Blueprint $table): void {
            $table->string('name', 64)->primary();
            $table->unsignedBigInteger('version')->default(0);
        });

        DB::table('access_locks')->insert(['name' => 'super_admin', 'version' => 0]);
    }

    public function down(): void
    {
        Schema::dropIfExists('access_locks');
    }
};

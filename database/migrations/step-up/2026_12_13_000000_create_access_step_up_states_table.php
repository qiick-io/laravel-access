<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('access_step_up_states', static function (Blueprint $table): void {
            $table->string('account_key', 64)->primary();
            $table->longText('payload');
            $table->dateTime('expires_at')->nullable()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('access_step_up_states');
    }
};

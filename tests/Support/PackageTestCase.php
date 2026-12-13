<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support;

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Testing\FakeAuthorizationResponderService;
use Qiick\Access\Testing\FakeRoleCatalogService;
use Qiick\Access\Testing\FakeTwoFactorPolicy;
use Qiick\Access\Testing\FakeTwoFactorResponderService;
use Spatie\Permission\PermissionServiceProvider;

/**
 * Boots a Testbench Laravel app with the package provider. CI runs the suite
 * on Laravel 12 and 13, and on SQLite / PostgreSQL / MySQL / MariaDB.
 */
abstract class PackageTestCase extends TestCase
{
    /**
     * Every super-admin write takes the access_locks mutex, so each test
     * database has the table, as an app that runs the package migrations does.
     */
    protected function setUp(): void
    {
        parent::setUp();
        Http::preventStrayRequests();
        // Laravel only refuses an unmatched process while recording fakes.
        Process::fake([]);
        Process::preventStrayProcesses();

        if (! Schema::hasTable('access_locks')) {
            (require dirname(__DIR__, 2).'/database/migrations/locks/2026_12_01_000000_create_access_locks_table.php')->up();
        }
    }

    /**
     * @param  Application  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [
            PermissionServiceProvider::class,
            AccessServiceProvider::class,
        ];
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('access.permission_enum', FakePermissionEnum::class);
        $app['config']->set('permission.register_permission_check_method', false);
        $app['config']->set('permission.events_enabled', true);

        $app->instance(RoleCatalogContract::class, new FakeRoleCatalogService);
        $app->instance(TwoFactorPolicyContract::class, new FakeTwoFactorPolicy);
        $app->instance(TwoFactorResponderContract::class, new FakeTwoFactorResponderService);
        $app->instance(AuthorizationResponderContract::class, new FakeAuthorizationResponderService);

        $connection = getenv('DB_CONNECTION') ?: 'testing';
        $app['config']->set('database.default', $connection);

        if (in_array($connection, ['sqlite', 'testing'], true)) {
            $app['config']->set("database.connections.{$connection}", [
                'driver' => 'sqlite',
                'database' => getenv('DB_DATABASE') ?: ':memory:',
                'prefix' => '',
                'foreign_key_constraints' => true,
            ]);
        }

        if (in_array($connection, ['mysql', 'mariadb', 'pgsql'], true)) {
            $app['config']->set("database.connections.{$connection}", [
                'driver' => $connection === 'mariadb' ? 'mariadb' : $connection,
                'host' => getenv('DB_HOST') ?: '127.0.0.1',
                'port' => getenv('DB_PORT') ?: ($connection === 'pgsql' ? '5432' : '3306'),
                'database' => getenv('DB_DATABASE') ?: 'laravel_access',
                'username' => getenv('DB_USERNAME') ?: ($connection === 'pgsql' ? 'postgres' : 'root'),
                'password' => getenv('DB_PASSWORD') !== false ? (string) getenv('DB_PASSWORD') : '',
                'charset' => $connection === 'pgsql' ? 'utf8' : 'utf8mb4',
                'prefix' => '',
                'strict' => true,
            ]);
        }
    }
}

<?php

declare(strict_types=1);

use Illuminate\Support\Defer\DeferredCallbackCollection;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Laravel\SpatieTeamContext;
use Qiick\Access\Laravel\SpatieTeamQueueBoundary;
use Qiick\Access\Tests\Support\Jobs\CaptureTeamIdJob;
use Qiick\Access\Tests\Support\Jobs\SwitchTeamJob;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;

beforeEach(function (): void {
    CaptureTeamIdJob::reset();

    config()->set('queue.default', 'database');
    config()->set('queue.connections.database', [
        'driver' => 'database',
        'table' => 'jobs',
        'queue' => 'default',
        'retry_after' => 90,
    ]);
    config()->set('database.default', 'sqlite');
    config()->set('database.connections.sqlite', [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'prefix' => '',
    ]);
    app('db')->purge();
    app('db')->reconnect();

    Schema::create('jobs', function ($table): void {
        $table->bigIncrements('id');
        $table->string('queue')->index();
        $table->longText('payload');
        $table->unsignedTinyInteger('attempts');
        $table->unsignedInteger('reserved_at')->nullable();
        $table->unsignedInteger('available_at');
        $table->unsignedInteger('created_at');
    });

    $this->app->register(PermissionServiceProvider::class);
    $this->app->singleton(TeamContextContract::class, SpatieTeamContext::class);
});

afterEach(function (): void {
    CaptureTeamIdJob::reset();
    Schema::dropIfExists('jobs');
});

it('preserves the shared permission cache across async job boundaries and team switches', function (): void {
    $registrar = app(PermissionRegistrar::class);
    $cache = $registrar->getCacheRepository();
    $cache->put($registrar->cacheKey, ['warm'], 3600);
    $boundary = app(SpatieTeamQueueBoundary::class);

    $boundary->begin('database');
    expect($cache->get($registrar->cacheKey))->toBe(['warm']);

    app(TeamContextContract::class)->switchTo('org-A');
    expect($cache->get($registrar->cacheKey))->toBe(['warm'])
        ->and($registrar->getPermissionsTeamId())->toBe('org-A');

    $boundary->end('database');
    expect($cache->get($registrar->cacheKey))->toBe(['warm'])
        ->and($registrar->getPermissionsTeamId())->toBeNull();
});

it('resets the Spatie team id between database queue workers so job 2 does not inherit job 1', function (): void {
    SwitchTeamJob::dispatch('org-A');
    CaptureTeamIdJob::dispatch();

    expect(app('db')->table('jobs')->count())->toBe(2);

    $this->artisan('queue:work', [
        '--once' => true,
        '--queue' => 'default',
    ])->assertSuccessful();

    // After job 1 (switchTo org-A), the provider must have cleared the team again.
    expect(app(PermissionRegistrar::class)->getPermissionsTeamId())->toBeNull();

    $this->artisan('queue:work', [
        '--once' => true,
        '--queue' => 'default',
    ])->assertSuccessful();

    expect(CaptureTeamIdJob::$teamIds)->toHaveCount(1)
        ->and(CaptureTeamIdJob::$teamIds[0])->toBeNull()
        ->and(app('db')->table('jobs')->count())->toBe(0);
})->group('engines');

it('restores the request Spatie team after a sync-connection nested job', function (): void {
    config()->set('queue.default', 'sync');
    config()->set('queue.connections.sync', ['driver' => 'sync']);

    app(TeamContextContract::class)->switchTo('org-A');
    expect(app(TeamContextContract::class)->currentId())->toBe('org-A');

    SwitchTeamJob::dispatch('org-B');

    expect(app(TeamContextContract::class)->currentId())->toBe('org-A')
        ->and(app(PermissionRegistrar::class)->getPermissionsTeamId())->toBe('org-A');
});

it('restores the request Spatie team after a job on the deferred connection runs', function (): void {
    config()->set('queue.connections.deferred', ['driver' => 'deferred']);
    config()->set('queue.default', 'deferred');
    app(TeamContextContract::class)->switchTo('org-A');

    SwitchTeamJob::dispatch('org-B');
    // What Laravel runs after the response is sent, in the same process.
    app(DeferredCallbackCollection::class)->invoke();

    expect(app(TeamContextContract::class)->currentId())->toBe('org-A')
        ->and(app(PermissionRegistrar::class)->getPermissionsTeamId())->toBe('org-A');
});

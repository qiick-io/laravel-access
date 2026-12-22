<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Qiick\Access\Console\Commands\PruneResourceGrantsCommand;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Principals\Principal;
use Qiick\Access\Resources\GuardsResourcePerimeterTrait;
use Qiick\Access\Resources\GuardsResourceRoleWritesTrait;
use Qiick\Access\Resources\PerimeterEvaluatorService;
use Qiick\Access\Resources\PerimeterMemoService;
use Qiick\Access\Resources\ResourceEpochService;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Qiick\Access\Resources\WriteResourceGrantAction;
use RuntimeException;
use Spatie\Permission\Events\RoleAttachedEvent;
use Spatie\Permission\Events\RoleDetachedEvent;

/** Loads resource access only for products that have selected the common perimeter.
 *
 * @internal
 */
final class ResourceAccessServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->scoped(PerimeterEvaluatorService::class);
        $this->app->scoped(PerimeterMemoService::class);
        // The probe owns an independent PDO per live reader connection.
        $this->app->singleton(ResourceEpochService::class);
        $this->app->scoped(WriteResourceGrantAction::class);
        $this->app->scoped(ResourceRoleWriteContextService::class);
    }

    public function boot(): void
    {
        // Warm the singleton in the application that Octane clones per request.
        $this->app->make(ResourceEpochService::class);

        foreach ([ResourceRegistryService::class, PerimeterActorResolverContract::class, ActiveUsersContract::class,
            ResourceGrantGovernanceContract::class, ResourceRoleDelegationContract::class] as $required) {
            if (! $this->app->bound($required)) {
                throw new RuntimeException("Resource grants require a product binding for {$required}.");
            }
        }

        foreach ($this->app->make(ResourceRegistryService::class)->types() as $resource) {
            if ($resource->model !== null && ! in_array(GuardsResourcePerimeterTrait::class, class_uses_recursive($resource->model), true)) {
                throw new RuntimeException('Registered resource models must use the protected perimeter builder.');
            }

            if ($resource->organisationColumn !== null && config('permission.teams') !== true) {
                throw new RuntimeException('Tenant resource grants require Spatie teams.');
            }
        }

        if (! in_array(GuardsResourceRoleWritesTrait::class, class_uses_recursive(MigrationSettings::userModel()), true)) {
            throw new RuntimeException('Configured users must use guarded resource role writes.');
        }

        $this->app->make('events')->listen([
            'Illuminate\\Foundation\\Http\\Events\\RequestHandled',
            'Laravel\\Octane\\Events\\RequestReceived',
            'Laravel\\Octane\\Events\\RequestTerminated',
            'Laravel\\Octane\\Events\\TaskTerminated',
            'Laravel\\Octane\\Events\\TickTerminated',
            JobProcessing::class, JobProcessed::class, JobFailed::class,
        ], static function (): void {
            $container = Container::getInstance();

            if ($container->resolved(PerimeterMemoService::class)) {
                $container->make(PerimeterMemoService::class)->flush();
            }
        });

        $migrations = __DIR__.'/../../database/migrations/resources';

        if (config('access.resource_grants.migrations') === true) {
            $this->loadMigrationsFrom($migrations);
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([$migrations => database_path('migrations')], 'access-resource-migrations');
            $this->commands([PruneResourceGrantsCommand::class]);

            if (config('access.resource_grants.schedule') === true) {
                $this->callAfterResolving(Schedule::class, static function (Schedule $schedule): void {
                    $schedule->command(PruneResourceGrantsCommand::class)->daily()->onOneServer()->withoutOverlapping();
                });
            }
        }

        $roleClass = config()->string('permission.models.role');
        $this->app->make('events')->listen('eloquent.creating: '.$roleClass, static function (Model $role): void {
            if ($role->getAttribute('public_id') === null && $role->getConnection()->getSchemaBuilder()->hasColumn($role->getTable(), 'public_id')) {
                $role->setAttribute('public_id', (string) Str::uuid7());
            }
        });
        $principalClass = config()->string('access.principals.model');
        $this->app->make('events')->listen('eloquent.updating: '.$principalClass, static function (Principal $principal): void {
            if ($principal->isDirty('owner_principal_id')) {
                throw new RuntimeException('An established resource principal owner cannot be rebound in place.');
            }
        });

        foreach ([RoleAttachedEvent::class, RoleDetachedEvent::class] as $eventClass) {
            $this->app->make('events')->listen($eventClass, static function (RoleAttachedEvent|RoleDetachedEvent $event): void {
                if (in_array(GuardsResourceRoleWritesTrait::class, class_uses_recursive($event->model), true)) {
                    try {
                        app(ResourceRoleWriteContextService::class)->assertHeld($event->model);
                    } catch (\LogicException $exception) {
                        logger()->warning('A resource role changed outside its guarded transaction.');

                        throw $exception;
                    }
                }
            });
        }

        foreach (['eloquent.deleting: *', 'eloquent.restoring: *'] as $modelEvent) {
            $this->app->make('events')->listen($modelEvent, static function (string $event, array $payload): void {
                $group = $payload[0] ?? null;

                if ($group instanceof UserGroup) {
                    app(ResourceRoleWriteContextService::class)->assertHeld($group);
                }
            });
        }
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Database\Events\TransactionRolledBack;
use Illuminate\Hashing\HashManager;
use Illuminate\Queue\SyncQueue;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rules\Password;
use Qiick\Access\Console\Commands\CheckAccessCommand;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Contracts\PrincipalNarrowingContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\GateBefore;
use Qiick\Access\Http\Middleware\EnsureTwoFactorIsEnabledMiddleware;
use Qiick\Access\Passwords\Argon2IdHasher;
use Qiick\Access\Passwords\LegacyPasswordRehashService;
use Qiick\Access\Passwords\PasswordPolicyService;
use Qiick\Access\Passwords\PwnedPasswordVerifierService;
use Qiick\Access\Principals\EloquentPrincipalDirectory;
use Qiick\Access\Principals\NoPrincipalNarrowingService;
use Qiick\Access\Principals\UserDeletionProtectionService;
use Qiick\Access\Resources\PerimeterSubjectsService;
use Qiick\Access\Resources\ResourceGrantInventoryService;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Rules\CommonPasswordRule;
use Qiick\Access\SuperAdminGuard;
use ReflectionClass;
use RuntimeException;
use Spatie\Permission\Contracts\Role as RoleContract;
use Spatie\Permission\Events\PermissionAttachedEvent;
use Spatie\Permission\Events\PermissionDetachedEvent;
use Spatie\Permission\Events\RoleAttachedEvent;
use Spatie\Permission\Events\RoleDetachedEvent;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;

/**
 * Registers the package in a Laravel app. Auto-discovered through
 * `extra.laravel.providers` in composer.json.
 *
 * Boots Gate::before via GateBefore, scoped EffectivePermissionResolver,
 * required-binding checks, and refuses
 * permission.register_permission_check_method !== false and
 * permission.events_enabled !== true. Also merges
 * config, binds AccessContext / ContainerActorResolver, stamps API actors onto
 * queued jobs, clears context and resolver caches on Octane / request / job
 * boundaries, isolates Spatie team ids via SpatieTeamQueueBoundary, and loads
 * package group, principal and lock migrations per access.migrations.groups /
 * access.migrations.principals / access.migrations.locks.
 *
 * @api
 */
final class AccessServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigDefaults();

        $this->registerActorContext();
        $this->registerTeamsAndGroups();
        $this->registerPermissions();
        $this->registerPrincipals();
        $this->registerGuards();
        $this->registerPasswords();

        // Retained grant reads also work without the product's live perimeter bindings.
        $this->app->bind(ResourceGrantInventoryService::class, static fn (Application $app): ResourceGrantInventoryService => new ResourceGrantInventoryService(
            $app->make(DatabaseManager::class),
            static fn (): array => [$app->make(ResourceRegistryService::class), $app->make(PerimeterSubjectsService::class)],
        ));

        if ($this->app->make(ConfigRepository::class)->get('access.resource_grants.enabled') === true) {
            $this->app->register(ResourceAccessServiceProvider::class);
        }

        if ($this->app->make(ConfigRepository::class)->get('access.step_up.enabled') === true) {
            $this->app->register(StepUpServiceProvider::class);
        }
    }

    /**
     * Who is acting: the per-request actor context, its queue stamping and the resolver.
     */
    private function registerActorContext(): void
    {
        $this->app->scoped(AccessContext::class, AccessContext::class);
        $this->app->singleton(ActorPayloadStamper::class, ActorPayloadStamper::class);
        // Scoped so concurrent Octane requests do not share the sync save stack.
        $this->app->scoped(SpatieTeamQueueBoundary::class, SpatieTeamQueueBoundary::class);

        $this->app->scoped(ActorResolverContract::class, function (Application $app): ActorResolverContract {
            return new ContainerActorResolver(
                $app->make(ConfigRepository::class),
                $app->make(AuthFactory::class),
                $app,
            );
        });
    }

    /**
     * The team context and the group roles read inside it.
     */
    private function registerTeamsAndGroups(): void
    {
        // An alias, so the boot checks can tell this default from a product
        // binding without building the product's (binding drops it).
        $this->app->singleton(NoTeamContext::class);
        $this->app->alias(NoTeamContext::class, TeamContextContract::class);

        // Products enabling teams bind TeamContextContract to SpatieTeamContext; this
        // binding is what wires the resolver flush into switchTo() (C29).
        $this->app->bind(SpatieTeamContext::class, function (Application $app): SpatieTeamContext {
            return new SpatieTeamContext(
                $app->make(PermissionRegistrar::class),
                $app->make(AuthFactory::class),
                // The current container: a singleton adapter built at boot is
                // copied into each Octane sandbox (#69).
                static function (): void {
                    Container::getInstance()->make(EffectivePermissionResolver::class)->flush();
                },
            );
        });

        // Scoped: it holds the TeamContextContract, which a product may bind scoped (#66).
        // An alias, so the boot checks can tell the package default from a
        // product binding without building the product's (binding drops it).
        $this->app->scoped(EloquentGroupRoleSource::class, function (Application $app): EloquentGroupRoleSource {
            return new EloquentGroupRoleSource(
                $app->make(DatabaseManager::class),
                $app->make(TeamContextContract::class),
                $app->make(ConfigRepository::class),
            );
        });
        $this->app->alias(EloquentGroupRoleSource::class, GroupRoleSourceContract::class);
    }

    /**
     * The permission vocabulary, the effective-permission resolver and the Gate hook.
     */
    private function registerPermissions(): void
    {
        $this->app->singleton(PermissionVocabularyContract::class, function (Application $app): PermissionVocabularyContract {
            $config = $app->make(ConfigRepository::class);
            $enumClass = $config->get('access.permission_enum');

            if (! is_string($enumClass) || $enumClass === '') {
                throw new RuntimeException(
                    'Set access.permission_enum to your PermissionEnum class, or bind PermissionVocabularyContract yourself.',
                );
            }

            return new SpatiePermissionVocabulary($enumClass);
        });

        $this->app->scoped(EffectivePermissionResolver::class, function (Application $app): EffectivePermissionResolver {
            return new EffectivePermissionResolver(
                $app->make(RoleCatalogContract::class),
                $app->make(GroupRoleSourceContract::class),
                $app->make(PermissionVocabularyContract::class),
                $app->make(TeamContextContract::class),
                $app->make(PermissionRegistrar::class),
            );
        });

        // Singleton is safe: GateBefore resolves scoped deps from the container
        // on each invoke. Closing over concrete scoped instances at boot
        // would pin a warm resolver across requests.
        $this->app->singleton(GateBefore::class, function (Application $app): GateBefore {
            return new GateBefore;
        });
    }

    /**
     * The principal directory and the boot checks.
     */
    private function registerPrincipals(): void
    {
        $this->app->bindIf(PrincipalNarrowingContract::class, NoPrincipalNarrowingService::class);

        $this->app->singleton(PrincipalDirectoryContract::class, function (Application $app): PrincipalDirectoryContract {
            return new EloquentPrincipalDirectory(
                $app->make(DatabaseManager::class),
                $app->make('events'),
                $app->make(ConfigRepository::class),
            );
        });

        $this->app->singleton(AccessBootChecks::class, function (Application $app): AccessBootChecks {
            return new AccessBootChecks($app);
        });
    }

    /**
     * The two-factor middleware and the super-admin guard.
     */
    private function registerGuards(): void
    {
        // Scoped: it holds the scoped ActorResolverContract and the product's policy (#66).
        $this->app->scoped(EnsureTwoFactorIsEnabledMiddleware::class, function (Application $app): EnsureTwoFactorIsEnabledMiddleware {
            return new EnsureTwoFactorIsEnabledMiddleware(
                $app->make(ActorResolverContract::class),
                $app->make(TwoFactorPolicyContract::class),
                $app->make(TwoFactorResponderContract::class),
                $app->make(ConfigRepository::class),
            );
        });

        // ActiveUsersContract is product-bound; resolving SuperAdminGuard fails closed until then.
        // Scoped like the resolver it holds: a singleton would keep the first
        // scope's resolver and its cached verdicts in a long-lived worker (#66).
        $this->app->scoped(SuperAdminGuard::class, function (Application $app): SuperAdminGuard {
            return new SuperAdminGuard(
                $app->make(EffectivePermissionResolver::class),
                $app->make(ActiveUsersContract::class),
            );
        });
    }

    /**
     * The fleet password policy and Argon2id hashing (NIST SP 800-63B-4, decided
     * fleet-wide). Hashing is the fleet's choice, not a product setting, so the
     * driver is set here; Laravel's `hashing.argon` costs apply. The package's
     * argon2id driver also verifies legacy bcrypt hashes, which the next sign-in
     * rehashes (`hashing.rehash_on_login`).
     */
    private function registerPasswords(): void
    {
        $this->app->scoped(LegacyPasswordRehashService::class);
        $this->app->singleton(CommonPasswordRule::class);
        $config = $this->app->make(ConfigRepository::class);
        $config->set('hashing.driver', 'argon2id');
        // A partly published hashing.argon would fall back to ArgonHasher's bare
        // defaults (1 MiB); Laravel's shipped costs (64 MiB, 1 thread, 4 passes)
        // fill the missing keys.
        $argon = $config->get('hashing.argon');
        $config->set('hashing.argon', ['memory' => 65536, 'threads' => 1, 'time' => 4, ...(is_array($argon) ? $argon : [])]);

        $this->callAfterResolving('hash', function (HashManager $hash): void {
            $hash->extend('argon2id', function (Application $app): Argon2IdHasher {
                $options = $app->make(ConfigRepository::class)->get('hashing.argon');

                return new Argon2IdHasher(is_array($options) ? $options : []);
            });
            // A provider that resolved a driver before this one would keep
            // Laravel's own; drop it, and the Hasher contract singleton built on it.
            $hash->forgetDrivers();
            $this->app->forgetInstance('hash.driver');
        });

        $this->app->extend(UncompromisedVerifier::class, static function (mixed $verifier, Application $app): PwnedPasswordVerifierService {
            return $app->make(PwnedPasswordVerifierService::class);
        });
    }

    public function boot(): void
    {
        $config = $this->app->make(ConfigRepository::class);

        $this->loadTranslationsFrom(__DIR__.'/../../lang', 'access');
        // Packages boot before the product's providers, so a product's own
        // Password::defaults() call replaces this one.
        Password::defaults(static fn (): Password => Container::getInstance()->make(PasswordPolicyService::class)->rule());

        $this->app->make(AccessBootChecks::class)->assert();
        $this->app->booted(function (): void {
            $checks = $this->app->make(AccessBootChecks::class);
            $config = $this->app->make(ConfigRepository::class);
            $checks->assertTeamContextTracksSpatieTeams($config);
            $checks->assertGroupMemberModelOnTheGroupConnection($config);
        });

        foreach (['groups', 'principals', 'locks'] as $migrationSet) {
            if ($config->get("access.migrations.{$migrationSet}", true) === true) {
                $this->loadMigrationsFrom(__DIR__."/../../database/migrations/{$migrationSet}");
            }
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../../config/access.php' => config_path('access.php'),
            ], 'access-config');

            // Migration basenames identify applied migrations and order their dependencies.
            $this->publishes([
                __DIR__.'/../../database/migrations/groups' => database_path('migrations'),
                __DIR__.'/../../database/migrations/principals' => database_path('migrations'),
                __DIR__.'/../../database/migrations/locks' => database_path('migrations'),
            ], 'access-migrations');

            // Spatie's own file, dated before the group migration that needs
            // its roles table. Spatie's tag would date it today. Only the tag
            // publishes it: `vendor:publish --all` also runs Spatie's own tag,
            // and two copies would create the same tables twice.
            $this->addPublishGroup('access-permission-migrations', [
                dirname((string) (new ReflectionClass(PermissionServiceProvider::class))->getFileName(), 2)
                    .'/database/migrations/create_permission_tables.php.stub' => $this->permissionMigrationPath(),
            ]);

            $this->commands([CheckAccessCommand::class]);
        }

        $this->registerGateBefore();
        $this->registerOctaneClears();
        $this->registerRequestClears();
        $this->registerQueueActorPropagation();
        $this->registerPermissionEventClears();

        if ($config->get('access.migrations.principals', true) === true) {
            UserDeletionProtectionService::register();
        }

        $this->registerReservedRoleNameGuard();

        // SQLite drops a table's triggers whenever a migration rebuilds it, so
        // the package rules are restored after every migrate run.
        // A dry run (--pretend) must not execute DDL. Only the
        // default connection is restored, which is the migrated one under
        // `migrate --database`.
        Event::listen(MigrationsEnded::class, static function (MigrationsEnded $event): void {
            if (($event->options['pretend'] ?? false) !== true) {
                AccessSchema::ensureConstraints();
            }
        });
    }

    /**
     * A permission migration the product already has is kept, under its name:
     * a second copy would create the same tables twice.
     */
    private function permissionMigrationPath(): string
    {
        $existing = glob(database_path('migrations/*_create_permission_tables.php'));

        return is_array($existing) && $existing !== []
            ? $existing[0]
            : database_path('migrations/2026_11_22_000000_create_permission_tables.php');
    }

    /**
     * mergeConfigFrom() at every depth (F1). Unlike mergeConfigFrom() it also
     * runs on a cached configuration: a cache built before an upgrade, with
     * the old shallow merge, can lack a new nested key, and a boot error
     * there would keep Artisan from reaching config:clear. Merging again
     * changes nothing the product set.
     *
     * @throws RuntimeException when config/access.php or one of its sections is not a map
     */
    private function mergeConfigDefaults(): void
    {
        $config = $this->app->make(ConfigRepository::class);
        $defaults = require __DIR__.'/../../config/access.php';

        if (! is_array($defaults)) {
            throw new RuntimeException('The shipped config/access.php must return an array.');
        }

        $config->set('access', ConfigDefaultsMerger::merge($defaults, $config->get('access', [])));
    }

    private function registerGateBefore(): void
    {
        // Exactly one callback. With the default switches it is the
        // first-class callable of GateBefore, so getClosureThis() still
        // identifies it.
        $this->app->make(Gate::class)->before($this->app->make(GateBefore::class)(...));
    }

    private function registerOctaneClears(): void
    {
        $events = $this->app->make('events');

        // String names only — no Illuminate\Foundation imports in src/ (Arch).
        $octaneNamespace = 'Laravel\\Octane\\Events\\';

        foreach (['RequestReceived', 'RequestTerminated', 'TaskTerminated', 'TickTerminated'] as $shortName) {
            $event = $octaneNamespace.$shortName;

            if ($this->eventClassExists($event)) {
                $events->listen($event, function (): void {
                    AccessContext::clear();
                    $this->flushResolver();
                });
            }
        }
    }

    private function registerRequestClears(): void
    {
        // String name — avoid importing Illuminate\Foundation\Http\Events\RequestHandled.
        // Flush the resolver immediately; clear AccessContext on terminate so
        // terminating/defer callbacks and nested app()->handle() sub-requests
        // still see the actor.
        $events = $this->app->make('events');
        $events->listen('Illuminate\\Foundation\\Http\\Events\\RequestHandled', function (): void {
            $this->flushResolver();
            $this->app->terminating(static function (): void {
                AccessContext::clear();
            });
        });
    }

    private function registerQueueActorPropagation(): void
    {
        // Do not call createPayloadUsing(null): that would wipe other packages'
        // hooks (including illuminate:log:context).
        Queue::createPayloadUsing(function (mixed $connection, mixed $queue, array $payload): array {
            return Container::getInstance()->make(ActorPayloadStamper::class)->stamp();
        });

        (new QueueActorBoundaryService)->listen(
            $this->app->make('events'),
            (new ReflectionClass(SyncQueue::class))->hasMethod('raiseJobAttemptedEvent'),
        );
    }

    private function registerPermissionEventClears(): void
    {
        $forget = function (object $event): void {
            $model = $event->model ?? null;

            if ($model instanceof Authenticatable) {
                Container::getInstance()->make(EffectivePermissionResolver::class)->forget($model);
            } elseif ($model instanceof RoleContract) {
                $this->flushResolver();
            }
        };

        Event::listen(RoleAttachedEvent::class, $forget);
        Event::listen(RoleDetachedEvent::class, $forget);
        Event::listen(PermissionAttachedEvent::class, $forget);
        Event::listen(PermissionDetachedEvent::class, $forget);
        Event::listen(['eloquent.saved: *', 'eloquent.deleted: *'], static function (string $event, array $payload): void {
            $model = $payload[0] ?? null;
            $container = Container::getInstance();

            if ($model instanceof Model && $model instanceof Authenticatable && $container->resolved(EffectivePermissionResolver::class)) {
                $container->make(EffectivePermissionResolver::class)->forget($model);
            }
        });
        $this->app->booted(function (): void {
            $config = $this->app->make(ConfigRepository::class);

            foreach (['role', 'permission'] as $model) {
                $modelClass = $config->string("permission.models.{$model}");
                Event::listen(["eloquent.saved: {$modelClass}", "eloquent.deleted: {$modelClass}"], $this->flushResolver(...));
            }
        });
        // A verdict read during a write transaction cannot survive a rollback.
        Event::listen(TransactionRolledBack::class, $this->flushResolver(...));
    }

    private function registerReservedRoleNameGuard(): void
    {
        // Read from config, not PermissionRegistrar: building the registrar at
        // boot would freeze its teams settings before the product's config.
        $roleClass = $this->app->make(ConfigRepository::class)->get('permission.models.role');

        if (! is_string($roleClass)) {
            return;
        }

        Event::listen("eloquent.saving: {$roleClass}", function (Model $role): void {
            Container::getInstance()->make(ReservedRoleNameGuard::class)->assertAllowed($role);
        });
    }

    private function flushResolver(): void
    {
        // The current container: under Octane each request runs in a clone of
        // the boot container, with its own scoped resolver (#69).
        EffectivePermissionResolver::flushIfResolved();
    }

    private function eventClassExists(string $event): bool
    {
        return class_exists($event);
    }
}

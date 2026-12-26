<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Validation\Rule;
use Illuminate\Database\Connection;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Hashing\Argon2IdHasher as LaravelArgon2IdHasher;
use Illuminate\Hashing\BcryptHasher;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Laravel\AccessSchemaService;
use Qiick\Access\Passwords\Argon2IdHasher;
use Qiick\Access\Passwords\PasswordPolicyService;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Tests\Support\SpatieUser;
use Qiick\Access\Tests\Support\StiAdminUser;
use Spatie\Permission\Models\Role;

/*
 * F2: access:check exits 0 on a ready install and 1 with one line per
 * problem, for the deploy pipeline.
 */

beforeEach(function (): void {
    Schema::create('users', function (Blueprint $table): void {
        $table->id();
    });

    /** @var Migration $migration */
    $migration = require dirname(__DIR__, 3).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
    $migration->up();
    // The test case creates it for every test; here the package migration does.
    Schema::dropIfExists('access_locks');
    $this->artisan('migrate')->assertSuccessful();
    // Each run probes both hash writers; the OWASP baseline the probe accepts is about
    // seven times cheaper than Laravel's 64 MiB and time 4, which slowed every mutation run.
    config()->set('hashing.argon', ['memory' => 19456, 'threads' => 1, 'time' => 2]);
    // A ready install binds it; without it every run prints a warning.
    app()->instance(ActiveUsersContract::class, Mockery::mock(ActiveUsersContract::class));
});

afterEach(function (): void {
    foreach (['resource_grant_terms', 'resource_grants', 'resource_grant_epochs', 'resource_grant_source_slots', 'resource_grant_registry',
        'user_group_role', 'user_group_user', 'user_groups', 'principals', 'model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users', 'access_locks', 'access_step_up_states', 'migrations'] as $table) {
        Schema::dropIfExists($table);
    }
});

it('passes on a configured and migrated install (F2)', function (): void {
    $this->artisan('access:check')
        ->expectsOutputToContain('configuration, bindings and tables are ready')
        ->assertSuccessful();
})->group('engines');

it('warns when deactivated accounts cannot be told apart', function (): void {
    app()->offsetUnset(ActiveUsersContract::class);
    $this->artisan('access:check')
        ->expectsOutputToContain('ActiveUsersContract is not bound')
        ->assertSuccessful();

    app()->instance(ActiveUsersContract::class, Mockery::mock(ActiveUsersContract::class));
    $this->artisan('access:check')
        ->doesntExpectOutputToContain('ActiveUsersContract')
        ->assertSuccessful();
});

it('checks the live step-up store only when the module is enabled', function (): void {
    config()->set('access.step_up.enabled', true);
    $this->artisan('access:check')->expectsOutputToContain('Table [access_step_up_states] is missing')->assertFailed();
    (require dirname(__DIR__, 3).'/database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php')->up();
    $this->artisan('access:check')->assertSuccessful();

    Schema::table('access_step_up_states', static function (Blueprint $table): void {
        $table->dropIndex(['expires_at']);
    });
    $this->artisan('access:check')->expectsOutputToContain('access_step_up_states')->assertFailed();
})->group('engines', 'schema-validation');

it('detects stale provisioning and digest columns in the installed schema', function (): void {
    config()->set('access.resource_grants.enabled', true);
    (require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();
    $driver = DB::connection()->getDriverName();
    $columnType = static fn (int $length): string => match ($driver) {
        'sqlite' => 'varchar',
        'pgsql' => "character varying({$length})",
        default => "varchar({$length})",
    };

    $schema = app(AccessSchemaService::class);
    expect($schema->problems(DB::connection()->getSchemaBuilder(), true))->toBe([]);

    foreach (['user_groups' => 'source', 'user_group_user' => 'source', 'principals' => 'source',
        'resource_grants' => 'predicate_digest', 'resource_grant_epochs' => 'subject_key'] as $table => $column) {
        Schema::table($table, static function (Blueprint $blueprint) use ($column, $driver): void {
            // SQLite ignores varchar widths, so its drift is a different declared type.
            $definition = $driver === 'sqlite' ? $blueprint->text($column) : $blueprint->string($column, $column === 'source' ? 16 : 64);
            $definition->nullable($column === 'source')->change();
        });
    }

    $this->artisan('access:check')
        ->expectsOutput('Column [user_groups.source] must have type ['.$columnType(96).'].')
        ->expectsOutput('Column [user_group_user.source] must have type ['.$columnType(96).'].')
        ->expectsOutput('Column [principals.source] must have type ['.$columnType(96).'].')
        ->expectsOutput('Column [resource_grants.predicate_digest] must have type ['.$columnType(512).'].')
        ->expectsOutput('Column [resource_grant_epochs.subject_key] must have type ['.$columnType(512).'].')
        ->assertFailed();
})->group('engines', 'schema-validation');

it('detects an effect column with the wrong storage type or width', function (): void {
    config()->set('access.resource_grants.enabled', true);
    (require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();
    $driver = DB::connection()->getDriverName();

    $this->artisan('access:check')->assertSuccessful();

    Schema::table('resource_grants', static function (Blueprint $table) use ($driver): void {
        if ($driver === 'sqlite') {
            $table->text('effect')->change();
        } else {
            $table->string('effect', 4)->change();
        }
    });

    $type = match ($driver) {
        'sqlite' => 'varchar',
        'pgsql' => 'character varying(96)',
        default => 'varchar(96)',
    };

    $this->artisan('access:check')
        ->expectsOutput("Column [resource_grants.effect] must have type [{$type}].")
        ->assertFailed();
})->group('engines', 'schema-validation');

it('detects the beta SQLite grant trigger even when effect is declared varchar', function (): void {
    config()->set('access.resource_grants.enabled', true);
    (require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();

    $this->artisan('access:check')->assertSuccessful();

    DB::statement('DROP TRIGGER access_grant_row_shape_update');
    DB::statement("CREATE TRIGGER access_grant_shape_update BEFORE UPDATE ON resource_grants
        WHEN NEW.effect NOT IN ('allow', 'deny') BEGIN SELECT RAISE(ABORT, 'Invalid resource grant shape'); END");

    $this->artisan('access:check')
        ->expectsOutput('Missing trigger [access_grant_row_shape_update] on [resource_grants].')
        ->expectsOutputToContain('For a disposable beta database, run php artisan migrate:fresh --seed.')
        ->assertFailed();
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite does not distinguish an enum from a string in its column metadata.')
    ->group('engines', 'schema-validation');

it('reports unknown effects written directly to resource grants', function (): void {
    config()->set('access.resource_grants.enabled', true);
    (require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();
    $instant = now('UTC');
    $grant = [
        'subject_kind' => 'audience',
        'audience' => 'fixture.everyone',
        'resource_type' => 'fixture.item',
        'scope_kind' => 'boundary',
        'action_kind' => 'single',
        'action_key' => 'read',
        'action_version' => 1,
        'constraints' => '{}',
        'term_count' => 0,
        'predicate_digest' => 'sha256:v1:'.hash('sha256', '{}'),
        'source' => 'manual',
        'created_at' => $instant,
        'updated_at' => $instant,
    ];

    foreach (GrantEffectEnum::cases() as $effect) {
        DB::table('resource_grants')->insert([...$grant, 'public_id' => (string) Str::uuid7(), 'effect' => $effect->value]);
    }

    $this->artisan('access:check')->assertSuccessful();

    foreach (['future-effect-value', 'ALLOW', 'allow '] as $index => $effect) {
        DB::table('resource_grants')->insert([...$grant, 'public_id' => (string) Str::uuid7(), 'effect' => $effect]);
        $count = $index + 1;
        $this->artisan('access:check')
            ->expectsOutputToContain("Unrecognised values in [resource_grants.effect]. Affected row count is {$count}.")
            ->assertFailed();
    }
})->group('engines');

it('accepts a required lookup at the start of a composite index', function (): void {
    Schema::table('user_group_user', static function (Blueprint $table): void {
        $table->dropIndex(['expires_at']);
        $table->index(['expires_at', 'starts_at']);
    });

    $this->artisan('access:check')->assertSuccessful();
})->group('engines');

it('checks the live columns of named resource candidate relations (F2)', function (): void {
    config()->set('access.resource_grants.enabled', true);
    app()->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.item', 'fixture_union', 'id', 'organisation_id', ['read'],
            scopes: ['product' => 'product_id', 'linked' => new ResourceRelationData('fixture_relation', 'id', 'link_id', 'organisation_id')],
            attributes: [
                'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['equals']),
                'fixture.visibility-alias' => new ResourceAttributeData('visibility', 'text', ['equals']),
                'fixture.link' => new ResourceAttributeData('link_kind', 'text', ['equals'], relation: new ResourceRelationData('fixture_relation', 'id', 'link_id', 'organisation_id')),
            ], fieldColumn: 'field_key', candidateTables: ['selected' => 'fixture_candidate']),
        new ResourceTypeData('instance.item', 'fixture_instance_union', 'record_key', null, ['read'],
            candidateTables: ['missing' => 'fixture_instance_candidate']),
    ]));
    $diagnostic = 'Table [fixture_candidate] is missing on the default connection; run the migrations.';
    $this->artisan('access:check')->expectsOutput($diagnostic)
        ->expectsOutput('Table [fixture_instance_candidate] is missing on the default connection; run the migrations.')
        ->assertFailed();
    DB::statement('CREATE VIEW fixture_candidate AS SELECT id FROM users');
    DB::statement('CREATE VIEW fixture_instance_candidate AS SELECT id FROM users');

    try {
        $this->artisan('access:check')
            ->expectsOutput('Column [fixture_candidate.organisation_id] is missing on a registered resource candidate.')
            ->expectsOutput('Column [fixture_candidate.field_key] is missing on a registered resource candidate.')
            ->expectsOutput('Column [fixture_candidate.product_id] is missing on a registered resource candidate.')
            ->expectsOutput('Column [fixture_candidate.visibility] is missing on a registered resource candidate.')
            ->expectsOutput('Column [fixture_instance_candidate.record_key] is missing on a registered resource candidate.')
            ->doesntExpectOutput('Column [fixture_candidate.link_kind] is missing on a registered resource candidate.')
            ->assertFailed();
        $columns = app(AccessSchemaService::class)->candidateProblems(Schema::getFacadeRoot(), app(ResourceRegistryService::class));
        expect($columns)->toHaveCount(5);
    } finally {
        DB::statement('DROP VIEW fixture_candidate');
        DB::statement('DROP VIEW fixture_instance_candidate');
    }

    DB::statement('CREATE VIEW fixture_candidate AS SELECT id, id AS organisation_id, id AS field_key, id AS product_id, id AS visibility FROM users');
    DB::statement('CREATE VIEW fixture_instance_candidate AS SELECT id AS record_key FROM users');

    try {
        // The rest of the resource schema belongs to its own gate. This case
        // isolates the projected view columns from those diagnostics.
        expect(app(AccessSchemaService::class)->candidateProblems(Schema::getFacadeRoot(), app(ResourceRegistryService::class)))->toBe([]);
    } finally {
        DB::statement('DROP VIEW fixture_candidate');
        DB::statement('DROP VIEW fixture_instance_candidate');
    }
})->group('engines');

it('prints one line per missing table and exits 1 (F2)', function (string $missingTable): void {
    Schema::drop($missingTable);
    Schema::drop('user_group_role');

    $exitCode = Artisan::call('access:check');
    $problemLines = array_values(array_filter(explode("\n", trim(Artisan::output()))));

    expect($exitCode)->toBe(1)
        ->and($problemLines)->toBe([
            "Table [{$missingTable}] is missing on the default connection; run the migrations.",
            'Table [user_group_role] is missing on the default connection; run the migrations.',
            'For a disposable beta database, run php artisan migrate:fresh --seed. See UPGRADING.md#upgrading-from-a-beta.',
        ]);
})->with(['roles', 'permissions', 'model_has_roles', 'model_has_permissions', 'role_has_permissions', 'user_groups', 'user_group_user']);

it('names the missing membership start column on an earlier beta schema (F2)', function (): void {
    Schema::table('user_group_user', function (Blueprint $table): void {
        $table->dropColumn('starts_at');
    });

    $this->artisan('access:check')
        ->expectsOutputToContain('Column [user_group_user.starts_at] is missing')
        ->assertFailed();
});

it('names the missing membership grantor column, which erasure writes, even with the group migrations off (F2)', function (): void {
    Schema::table('user_group_user', function (Blueprint $table): void {
        $table->dropForeign(['granted_by']);
        $table->dropIndex(['granted_by']);
        $table->dropColumn('granted_by');
    });
    config()->set('access.migrations.groups', false);

    $this->artisan('access:check')
        ->expectsOutputToContain('Column [user_group_user.granted_by] is missing on the default connection; erasure would fail.')
        ->assertFailed();
});

it('rejects live schema drift after the migration was recorded (F2)', function (Closure $change, string $diagnostic): void {
    $change();

    $this->artisan('access:check')
        ->expectsOutput($diagnostic)
        ->expectsOutputToContain('UPGRADING.md#upgrading-from-a-beta')
        ->assertFailed();
})->with([
    'nullability' => [
        static fn () => Schema::table('access_locks', static fn (Blueprint $table) => $table->unsignedBigInteger('version')->nullable()->change()),
        'Column [access_locks.version] must be NOT NULL.',
    ],
    'nullable metadata' => [
        static fn () => Schema::table('principals', static fn (Blueprint $table) => $table->json('metadata')->nullable(false)->change()),
        'Column [principals.metadata] must allow NULL.',
    ],
    'wrong date type' => [
        static fn () => Schema::table('user_group_user', static fn (Blueprint $table) => $table->string('starts_at')->nullable()->change()),
        'Column [user_group_user.starts_at] must have type_name [datetime].',
    ],
    'unique key' => [
        static fn () => Schema::table('user_groups', static fn (Blueprint $table) => $table->dropUnique('user_groups_organisation_name_unique')),
        'Missing unique index on [user_groups.organisation_key, name, deletion_key].',
    ],
    'unique key with an extra column' => [
        static function (): void {
            Schema::table('user_groups', static function (Blueprint $table): void {
                $table->dropUnique('user_groups_organisation_name_unique');
                $table->unique(['organisation_key', 'name', 'deletion_key', 'public_id'], 'user_groups_longer_unique');
            });
        },
        'Missing unique index on [user_groups.organisation_key, name, deletion_key].',
    ],
    'index' => [
        static fn () => Schema::table('user_group_user', static fn (Blueprint $table) => $table->dropIndex(['expires_at'])),
        'Missing index on [user_group_user.expires_at].',
    ],
    'index with the lookup outside its leading columns' => [
        static function (): void {
            Schema::table('user_group_user', static function (Blueprint $table): void {
                $table->dropIndex(['expires_at']);
                $table->index(['starts_at', 'expires_at']);
            });
        },
        'Missing index on [user_group_user.expires_at].',
    ],
    'foreign key' => [
        static function (): void {
            Schema::table('principals', static fn (Blueprint $table) => $table->dropForeign(['owner_principal_id']));
            Schema::table('principals', static fn (Blueprint $table) => $table->foreign('owner_principal_id')->references('id')->on('principals')->nullOnDelete());
        },
        'Missing foreign key on [principals.owner_principal_id] to [principals.id] with ON DELETE RESTRICT.',
    ],
    'primary key' => [
        static function (): void {
            Schema::drop('access_locks');
            Schema::create('access_locks', static function (Blueprint $table): void {
                $table->string('name', 64)->unique();
                $table->unsignedBigInteger('version')->default(0);
            });
        },
        'Missing primary index on [access_locks.name].',
    ],
    'group pivot primary key' => [
        static function (): void {
            // A beta pivot: the pair is only unique, which managed MySQL refuses to create.
            Schema::drop('user_group_role');
            Schema::create('user_group_role', static function (Blueprint $table): void {
                $table->foreignId('user_group_id')->constrained('user_groups')->cascadeOnDelete();
                $table->foreignId('role_id')->index()->constrained('roles')->cascadeOnDelete();
                $table->dateTime('created_at')->nullable();
                $table->dateTime('updated_at')->nullable();
                $table->unique(['user_group_id', 'role_id']);
            });
        },
        'Missing primary index on [user_group_role.user_group_id, role_id].',
    ],
    'wrong foreign key target' => [
        static function (): void {
            Schema::table('principals', static fn (Blueprint $table) => $table->dropForeign(['owner_principal_id']));
            Schema::table('principals', static fn (Blueprint $table) => $table->foreign('owner_principal_id')->references('public_id')->on('user_groups')->restrictOnDelete());
        },
        'Missing foreign key on [principals.owner_principal_id] to [principals.id] with ON DELETE RESTRICT.',
    ],
    'trigger' => [
        static fn () => DB::statement('DROP TRIGGER user_groups_instance_org_xor_update'),
        'Missing trigger [user_groups_instance_org_xor_update] on [user_groups].',
    ],
])->group('schema-validation');

it('checks the live principal rule when organisations are required', function (): void {
    config()->set('access.principals.organisation_required', true);
    Schema::drop('principals');
    $migration = require dirname(__DIR__, 3).'/database/migrations/principals/2026_11_24_100000_create_principals_table.php';
    $migration->up();

    $this->artisan('access:check')->assertSuccessful();

    Schema::table('principals', static fn (Blueprint $table) => $table->dropUnique('principals_instance_singleton'));

    $this->artisan('access:check')
        ->expectsOutputToContain('Missing unique index on [principals.instance_type]')
        ->assertFailed();
})->group('engines');

it('checks the live resource grant schema and adopted role identifier', function (): void {
    config()->set('access.resource_grants.enabled', true);
    $migration = require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php';
    $migration->up();

    try {
        $this->artisan('access:check')->assertSuccessful();
        Schema::table('roles', static fn (Blueprint $table) => $table->dropUnique('access_roles_public_id_unique'));

        $this->artisan('access:check')
            ->expectsOutputToContain('Missing unique index on [roles.public_id]')
            ->assertFailed();
    } finally {
        $migration->down();
    }
})->group('engines');

it('requires the rule protecting instance groups on the writer', function (): void {
    $driver = DB::connection()->getDriverName();
    $drop = match ($driver) {
        'sqlite' => 'DROP TRIGGER user_groups_instance_org_xor_insert',
        'mysql' => 'ALTER TABLE user_groups DROP CHECK user_groups_instance_org_xor',
        default => 'ALTER TABLE user_groups DROP CONSTRAINT user_groups_instance_org_xor',
    };
    DB::statement($drop);

    $this->artisan('access:check')
        ->expectsOutputToContain($driver === 'sqlite' ? 'Missing trigger [user_groups_instance_org_xor_insert]' : 'Missing check constraint [user_groups_instance_org_xor]')
        ->assertFailed();
})->group('engines');

it('uses the package contract when the group switch is absent from an old published config', function (): void {
    config()->set('access.migrations', ['principals' => true]);
    Schema::table('user_groups', static fn (Blueprint $table) => $table->dropUnique('user_groups_organisation_name_unique'));

    $this->artisan('access:check')
        ->expectsOutputToContain('Missing unique index on [user_groups.organisation_key, name, deletion_key]')
        ->assertFailed();
});

it('passes on healthy product-owned tables before resource grants are enabled', function (): void {
    config()->set('access.migrations.groups', false);
    config()->set('access.migrations.principals', false);

    $this->artisan('access:check')->assertSuccessful();
});

it('checks legacy membership windows even when the product owns the groups', function (): void {
    config()->set('access.migrations.groups', false);
    Schema::table('user_group_user', static fn (Blueprint $table) => $table->dropColumn('starts_at'));

    $this->artisan('access:check')
        ->expectsOutput('Column [user_group_user.starts_at] is missing on the default connection.')
        ->assertFailed();
});

it('requires all product-owned group tables when the package source reads them', function (): void {
    config()->set('access.migrations.groups', false);

    foreach (['user_group_role', 'user_group_user', 'user_groups'] as $table) {
        Schema::drop($table);
    }

    $this->artisan('access:check')
        ->expectsOutputToContain('Table [user_groups] is missing')
        ->expectsOutputToContain('Table [user_group_user] is missing')
        ->expectsOutputToContain('Table [user_group_role] is missing')
        ->doesntExpectOutput('Column [user_group_user.starts_at] is missing on the default connection.')
        ->assertFailed();
});

it('uses server constraint and index metadata from the configured writer', function (): void {
    config()->set('access.resource_grants.enabled', true);
    $migration = require dirname(__DIR__, 3).'/database/migrations/resources/2026_12_02_000000_create_resource_grants_tables.php';
    $migration->up();

    try {
        $catalogue = Mockery::mock(QueryBuilder::class);
        $catalogue->shouldReceive('useWritePdo', 'where', 'whereRaw')->andReturnSelf();
        $catalogue->shouldReceive('exists')->andReturn(true, false);
        $connection = Mockery::mock(Connection::class);
        $connection->shouldReceive('getDriverName')->andReturn('pgsql');
        $connection->shouldReceive('getTablePrefix')->andReturn('test_');
        $connection->shouldReceive('table')->with('pg_constraint')->andReturn($catalogue);

        $liveSchema = Schema::getConnection()->getSchemaBuilder();
        $schema = Mockery::mock($liveSchema);
        $schema->shouldReceive('getConnection')->andReturn($connection);
        $schema->shouldReceive('getForeignKeys')->andReturnUsing(static fn (string $table): array => array_map(
            static fn (array $foreignKey): array => array_replace($foreignKey, ['foreign_table' => 'test_'.$foreignKey['foreign_table']]),
            $liveSchema->getForeignKeys($table),
        ));

        $problems = app(AccessSchemaService::class)->problems($schema, true);
        $diagnostics = implode("\n", $problems);

        expect($diagnostics)
            ->toContain('Missing check constraint [access_grant_row_shape] on [resource_grants].')
            ->toContain('Missing index [access_grant_principal_id_active] on [resource_grants].')
            ->not->toContain('Missing check constraint [user_groups_instance_org_xor]')
            ->not->toContain('Missing foreign key');
    } finally {
        $migration->down();
    }
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'Exercises server metadata in the SQLite mutation cell.');

it('names the principals table after the others (F2)', function (): void {
    Schema::drop('principals');

    $this->artisan('access:check')
        ->expectsOutputToContain('Table [principals] is missing on the default connection')
        ->assertFailed();
});

it('requires principal provenance columns on a product-owned table because erasure writes them (F2)', function (string $column): void {
    config()->set('access.migrations.principals', false);
    Schema::table('principals', function (Blueprint $table) use ($column): void {
        $table->dropUnique('principals_organisation_source_external_unique');
        $table->dropColumn('source_connection_key');
        $table->dropColumn($column);
    });

    $this->artisan('access:check')
        ->expectsOutputToContain('Columns [principals.source, principals.source_connection_public_id, principals.external_id] are required')
        ->assertFailed();
})->with(['source', 'source_connection_public_id', 'external_id']);

it('requires group connection provenance on package-owned groups or with resource grants enabled (F2)', function (): void {
    // Replace the table with the legacy product shape. Dropping its generated
    // key from the reference table would exercise SQLite DDL instead.
    Schema::drop('user_group_role');
    Schema::drop('user_group_user');
    Schema::drop('user_groups');
    Schema::create('user_groups', function (Blueprint $table): void {
        $table->id();
    });

    expect(Artisan::call('access:check'))->toBe(1)
        ->and(Artisan::output())->toContain('Column [user_groups.source_connection_public_id] is missing');

    config()->set('access.migrations.groups', false);
    expect(Artisan::call('access:check'))->toBe(1)
        ->and(Artisan::output())->not->toContain('Column [user_groups.source_connection_public_id] is missing');

    config()->set('access.resource_grants.enabled', true);
    expect(Artisan::call('access:check'))->toBe(1)
        ->and(Artisan::output())->toContain('Column [user_groups.source_connection_public_id] is missing');
});

it('skips the principals table when its migrations are off (F2)', function (): void {
    Schema::drop('principals');
    config()->set('access.migrations.principals', false);

    $this->artisan('access:check')->assertSuccessful();

    // An older published config without the switch loads the migration.
    config()->set('access.migrations', ['groups' => true]);

    $this->artisan('access:check')
        ->expectsOutputToContain('Table [principals] is missing')
        ->assertFailed();
});

it('reads the Spatie table names from the permission config (F2)', function (): void {
    config()->set('permission.table_names.roles', 'access_roles');

    $this->artisan('access:check')
        ->expectsOutputToContain('Table [access_roles] is missing')
        ->assertFailed();

    // Spatie uses the configured name as is: missing or empty is a problem.
    config()->set('permission.table_names.roles', 'roles');
    config()->set('permission.table_names.model_has_roles', '');
    config()->set('permission.table_names.role_has_permissions', null);

    $this->artisan('access:check')
        ->expectsOutputToContain('permission.table_names.model_has_roles must be a non-empty table name.')
        ->expectsOutputToContain('permission.table_names.role_has_permissions must be a non-empty table name.')
        ->assertFailed();
});

it('reports a failed boot check (F2)', function (): void {
    config()->set('permission.events_enabled', false);

    $this->artisan('access:check')
        ->expectsOutputToContain('permission.events_enabled must be true')
        ->assertFailed();
});

it('reports a resolver that cannot be built, which boot never builds (F2)', function (): void {
    config()->set('access.permission_enum', null);
    app()->forgetInstance(PermissionVocabularyContract::class);
    app()->forgetScopedInstances();

    $this->artisan('access:check')
        ->expectsOutputToContain('Set access.permission_enum')
        ->assertFailed();
});

it('reports an unreachable primary behind a healthy replica (F2)', function (): void {
    $defaultConnection = DB::getDefaultConnection();
    $replicaDatabase = tempnam(sys_get_temp_dir(), 'access-replica');
    config()->set('database.connections.split', [
        'driver' => 'sqlite',
        'read' => ['database' => $replicaDatabase],
        'write' => ['database' => '/nonexistent/access.sqlite'],
    ]);
    DB::setDefaultConnection('split');

    try {
        $this->artisan('access:check')
            ->expectsOutputToContain('The default database connection [split] is unreachable')
            ->assertFailed();
    } finally {
        DB::setDefaultConnection($defaultConnection);
        DB::purge('split');
        unlink($replicaDatabase);
    }
});

it('reports an unreachable default database (F2)', function (): void {
    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.unreachable', ['driver' => 'sqlite', 'database' => '/nonexistent/access.sqlite']);
    DB::setDefaultConnection('unreachable');

    try {
        $this->artisan('access:check')
            ->expectsOutputToContain('The default database connection [unreachable] is unreachable')
            ->assertFailed();
    } finally {
        DB::setDefaultConnection($defaultConnection);
    }
});

it('reads the tables on the primary, not on a replica that has them (F2)', function (): void {
    // Codex review of #62: hasTable() selects through the read PDO.
    $defaultConnection = DB::getDefaultConnection();
    $primaryDatabase = tempnam(sys_get_temp_dir(), 'access-primary');
    $replicaDatabase = tempnam(sys_get_temp_dir(), 'access-replica');
    $replica = new PDO('sqlite:'.$replicaDatabase);

    foreach (['roles', 'permissions', 'model_has_roles', 'model_has_permissions', 'role_has_permissions', 'user_groups', 'user_group_user', 'user_group_role', 'principals'] as $table) {
        $replica->exec("CREATE TABLE {$table} (id INTEGER)");
    }

    config()->set('database.connections.split', [
        'driver' => 'sqlite',
        'read' => ['database' => $replicaDatabase],
        'write' => ['database' => $primaryDatabase],
    ]);
    DB::setDefaultConnection('split');

    try {
        $this->artisan('access:check')
            ->expectsOutputToContain('Table [roles] is missing on the default connection')
            ->assertFailed();

        // Reads go back to the replica afterwards.
        expect(DB::connection('split')->select("SELECT name FROM sqlite_master WHERE name = 'roles'"))->toHaveCount(1);
    } finally {
        DB::setDefaultConnection($defaultConnection);
        DB::purge('split');
        unlink($primaryDatabase);
        unlink($replicaDatabase);
    }
});

it('does not require the group tables for a product group source with the group migrations off (F2)', function (): void {
    config()->set('access.migrations.groups', false);
    app()->forgetScopedInstances();
    app()->instance(GroupRoleSourceContract::class, new class implements GroupRoleSourceContract
    {
        public function roleIdsFor(Authenticatable $user): array
        {
            return [];
        }

        public function instanceRoleIdsFor(Authenticatable $user): array
        {
            return [];
        }
    });

    foreach (['user_group_role', 'user_group_user', 'user_groups'] as $table) {
        Schema::drop($table);
    }

    // Its tables are its own; its super-admins cannot be listed (C31).
    $exitCode = Artisan::call('access:check');

    expect($exitCode)->toBe(1)
        ->and(Artisan::output())->not->toContain('Table [user_group')
        ->toContain('cannot be listed');
});

it('requires every resource dependency even when a product manages its migrations (F2)', function (): void {
    config()->set('access.resource_grants.enabled', true);
    config()->set('access.migrations.groups', false);
    config()->set('access.migrations.principals', false);
    app()->forgetScopedInstances();
    app()->instance(GroupRoleSourceContract::class, Mockery::mock(GroupRoleSourceContract::class));

    foreach (['user_group_role', 'user_group_user', 'user_groups', 'principals'] as $table) {
        Schema::drop($table);
    }

    expect(Artisan::call('access:check'))->toBe(1);
    $diagnostic = Artisan::output();

    foreach (['principals', 'user_groups', 'user_group_role', 'user_group_user', 'resource_grants',
        'resource_grant_terms', 'resource_grant_source_slots', 'resource_grant_registry', 'resource_grant_epochs'] as $dependency) {
        expect($diagnostic)->toContain("Table [{$dependency}] is missing on the default connection");
    }
});

it('still requires the group tables when the package source reads product-owned tables (F2)', function (): void {
    // Externa 1.x: group migrations off, the same tables owned by the product.
    config()->set('access.migrations.groups', false);
    Schema::drop('user_group_role');

    $this->artisan('access:check')
        ->expectsOutputToContain('Table [user_group_role] is missing on the default connection')
        ->assertFailed();
});

it('keeps the configuration problems next to an unreachable database (F2)', function (): void {
    $defaultConnection = DB::getDefaultConnection();
    config()->set('permission.table_names.roles', '');
    config()->set('database.connections.unreachable', ['driver' => 'sqlite', 'database' => '/nonexistent/access.sqlite']);
    DB::setDefaultConnection('unreachable');

    try {
        $exitCode = Artisan::call('access:check');

        expect($exitCode)->toBe(1)
            ->and(Artisan::output())->toContain('permission.table_names.roles must be a non-empty table name.')
            ->toContain('The default database connection [unreachable] is unreachable');
    } finally {
        DB::setDefaultConnection($defaultConnection);
        DB::purge('unreachable');
    }
});

it('leaves the group tables to a product source that cannot be built here (F2)', function (): void {
    config()->set('access.migrations.groups', false);
    app()->forgetScopedInstances();
    app()->bind(GroupRoleSourceContract::class, static fn (): never => throw new LogicException('Needs a request.'));

    foreach (['user_group_role', 'user_group_user', 'user_groups'] as $table) {
        Schema::drop($table);
    }

    Artisan::call('access:check');

    expect(Artisan::output())->not->toContain('Table [user_groups]');
});

it('lists the users who hold super-admin together with other roles (C31)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    $superAdmin = Role::create(['name' => 'super-admin', 'guard_name' => 'web']);
    $reader = Role::create(['name' => 'reader', 'guard_name' => 'web']);
    $alone = SpatieUser::query()->create();
    $alone->roles()->attach($superAdmin);
    $direct = SpatieUser::query()->create();
    $direct->roles()->attach([$superAdmin->id, $reader->id]);
    $throughGroup = SpatieUser::query()->create();
    $throughGroup->roles()->attach($reader);
    // Also a direct super-admin: listed once.
    $twice = SpatieUser::query()->create();
    $twice->roles()->attach([$superAdmin->id, $reader->id]);
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => $superAdmin->id]);
    DB::table('user_group_user')->insert([['user_group_id' => $groupId, 'user_id' => $throughGroup->id], ['user_group_id' => $groupId, 'user_id' => $twice->id]]);

    $exitCode = Artisan::call('access:check');
    $output = Artisan::output();

    expect($exitCode)->toBe(1)
        ->and($output)->toContain("User [{$direct->id}] holds super-admin together with other roles")
        ->toContain("User [{$throughGroup->id}] holds super-admin together with other roles")
        ->not->toContain("User [{$alone->id}]")
        ->and(substr_count($output, "User [{$twice->id}]"))->toBe(1);
});

it('passes with a super-admin who holds nothing else (C31)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    SpatieUser::query()->create()->roles()->attach(Role::create(['name' => 'super-admin', 'guard_name' => 'web']));

    $this->artisan('access:check')->assertSuccessful();
});

it('checks group super-admin candidates only during their membership window (C31)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    $this->freezeSecond();
    $startsAt = now('UTC')->addMinute();
    $expiresAt = $startsAt->copy()->addMinute();
    $member = SpatieUser::query()->create();
    $member->roles()->attach(Role::create(['name' => 'reader', 'guard_name' => 'web']));
    $superAdmin = Role::create(['name' => 'super-admin', 'guard_name' => 'web']);
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => $superAdmin->id]);
    DB::table('user_group_user')->insert([
        'user_group_id' => $groupId,
        'user_id' => $member->id,
        'starts_at' => $startsAt,
        'expires_at' => $expiresAt,
    ]);
    $checkedMemberIds = [];
    SpatieUser::retrieved(function (SpatieUser $candidate) use (&$checkedMemberIds): void {
        $checkedMemberIds[] = $candidate->id;
    });

    $this->artisan('access:check')->assertSuccessful();
    expect($checkedMemberIds)->toBe([]);

    $this->travelTo($startsAt);
    $this->artisan('access:check')
        ->expectsOutputToContain("User [{$member->id}] holds super-admin together with other roles")
        ->assertFailed();
    expect($checkedMemberIds)->toBe([$member->id]);

    $this->travelTo($expiresAt);
    $this->artisan('access:check')->assertSuccessful();
    expect($checkedMemberIds)->toBe([$member->id]);
});

it('lists a mixed holder through the groups of an STI member model (C31)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('access.group_member_model', StiAdminUser::class);
    $superAdmin = Role::create(['name' => 'super-admin', 'guard_name' => 'web']);
    $member = SpatieUser::query()->create();
    $member->roles()->attach(Role::create(['name' => 'reader', 'guard_name' => 'web']));
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => $superAdmin->id]);
    DB::table('user_group_user')->insert(['user_group_id' => $groupId, 'user_id' => $member->id]);

    $this->artisan('access:check')
        ->expectsOutputToContain("User [{$member->id}] holds super-admin together with other roles")
        ->assertFailed();
});

it('lists direct holders through the users model when the group member model is not Eloquent (C31)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('access.group_member_model', stdClass::class);
    $mixed = SpatieUser::query()->create();
    $mixed->roles()->attach([Role::create(['name' => 'super-admin', 'guard_name' => 'web'])->id, Role::create(['name' => 'reader', 'guard_name' => 'web'])->id]);

    $this->artisan('access:check')
        ->expectsOutputToContain("User [{$mixed->id}] holds super-admin together with other roles")
        ->assertFailed();
});

it('lists an STI holder with a direct super-admin and another role from a group (C31)', function (): void {
    // Codex last check of #74: the inverse of the case above.
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('access.group_member_model', StiAdminUser::class);
    $member = SpatieUser::query()->create();
    $member->roles()->attach(Role::create(['name' => 'super-admin', 'guard_name' => 'web']));
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'readers', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => Role::create(['name' => 'reader', 'guard_name' => 'web'])->id]);
    DB::table('user_group_user')->insert(['user_group_id' => $groupId, 'user_id' => $member->id]);

    $this->artisan('access:check')
        ->expectsOutputToContain("User [{$member->id}] holds super-admin together with other roles")
        ->assertFailed();
});

it('requires Argon2id hashing with rehash on sign-in and a known password policy', function (string $key, mixed $value, string $problem): void {
    config()->set($key, $value);

    $this->artisan('access:check')
        ->expectsOutputToContain($problem)
        ->assertFailed();
})->with([
    ['hashing.driver', 'bcrypt', 'hashing.driver must be argon2id; the package sets it, so remove the product override.'],
    ['hashing.rehash_on_login', false, 'hashing.rehash_on_login must be true, or legacy bcrypt hashes are never replaced with Argon2id.'],
    ['access.passwords.policy', 'lax', 'access.passwords.policy must be strong, medium or weak.'],
    ['access.passwords.policy', null, 'access.passwords.policy must be strong, medium or weak.'],
]);

it('accepts rehash_on_login left out of the hashing config', function (): void {
    config()->set('hashing', array_diff_key(config('hashing'), ['rehash_on_login' => true]));

    $this->artisan('access:check')->assertSuccessful();
});

it('warns in production when Password::defaults() breaks NIST SP 800-63B-4, without failing', function (): void {
    app()->detectEnvironment(fn (): string => 'production');
    Password::defaults(fn (): Password => Password::min(12)->max(63)->mixedCase()->numbers()->rules(['string']));

    $this->artisan('access:check')
        ->expectsOutputToContain('Password::defaults() accepts 12 characters; NIST SP 800-63B-4 asks for 15 when the password is the only factor.')
        ->expectsOutputToContain('Password::defaults() refuses passwords over 63 characters; NIST SP 800-63B-4 asks to allow at least 64.')
        ->expectsOutputToContain('Password::defaults() has composition rules, which NIST SP 800-63B-4 forbids; use PasswordPolicyService::rule().')
        ->expectsOutputToContain('Password::defaults() skips the common-password blocklist; use PasswordPolicyService::rule().')
        ->expectsOutputToContain('Password::defaults() skips the context-specific words; use PasswordPolicyService::rule().')
        ->assertSuccessful();
});

it('names each composition rule and accepts the boundaries', function (string $composition): void {
    app()->detectEnvironment(fn (): string => 'production');
    Password::defaults(fn (): Password => app(PasswordPolicyService::class)->rule()->max(64)->{$composition}());

    $this->artisan('access:check')
        ->expectsOutputToContain('has composition rules')
        ->doesntExpectOutputToContain('accepts 15 characters')
        ->doesntExpectOutputToContain('refuses passwords over')
        ->doesntExpectOutputToContain('skips the common-password blocklist')
        ->doesntExpectOutputToContain('skips the context-specific words')
        ->assertSuccessful();
})->with(['mixedCase', 'letters', 'numbers', 'symbols']);

it('stays quiet in production on the package policy and outside production on any rule', function (): void {
    $this->artisan('access:check')->doesntExpectOutputToContain('Password::defaults()')->assertSuccessful();

    Password::defaults(fn (): Password => Password::min(6)->symbols());

    $this->artisan('access:check')->doesntExpectOutputToContain('Password::defaults()')->assertSuccessful();

    app()->detectEnvironment(fn (): string => 'production');
    Password::defaults(fn (): Password => app(PasswordPolicyService::class)->rule()->max(null));

    $this->artisan('access:check')->doesntExpectOutputToContain('Password::defaults()')->assertSuccessful();
});

it('warns in production when Password::defaults() is a legacy Rule object', function (): void {
    app()->detectEnvironment(fn (): string => 'production');
    Password::defaults(fn (): Rule => new class implements Rule
    {
        public function passes($attribute, $value): bool
        {
            return true;
        }

        public function message(): string
        {
            return '';
        }
    });

    $this->artisan('access:check')
        ->expectsOutputToContain('Password::defaults() is not a Password rule, so the NIST SP 800-63B-4 policy cannot be checked.')
        ->assertSuccessful();
});

it('warns in production when Password::defaults() cannot be built', function (): void {
    app()->detectEnvironment(fn (): string => 'production');
    Password::defaults(fn (): Password => throw new RuntimeException('broken'));

    $this->artisan('access:check')
        ->expectsOutputToContain('Password::defaults() cannot be built; see access.passwords.policy above.')
        ->assertSuccessful();
});

it('fails when another driver replaces the package Argon2id driver, whatever the config says', function (): void {
    // The Hasher contract stays the package's, so only the manager check can catch it.
    expect(app(Hasher::class))->toBeInstanceOf(Argon2IdHasher::class);
    Hash::extend('argon2id', fn (): LaravelArgon2IdHasher => new LaravelArgon2IdHasher);
    Hash::forgetDrivers();

    $this->artisan('access:check')
        ->expectsOutputToContain("The hash manager driver is not the package's Argon2id driver; remove the product binding or Hash::extend() that replaces it.")
        ->assertFailed();
});

it('fails when the Hasher contract is bound to another hasher', function (): void {
    app()->instance(Hasher::class, new BcryptHasher);

    $this->artisan('access:check')
        ->expectsOutputToContain("The Hasher binding is not the package's Argon2id driver")
        ->assertFailed();
});

it('probes the Hasher binding too, not only its class', function (): void {
    // The package's class with its constructor defaults: 1 MiB of memory.
    app()->instance(Hasher::class, new Argon2IdHasher);

    $this->artisan('access:check')
        ->expectsOutputToContain('The Hasher binding hashes with memory 1024 KiB and time 2; it must verify a test hash and meet the OWASP baseline of 19456 KiB and 2.')
        ->assertFailed();
});

it('fails when the Hasher binding makes hashes the hashed cast refuses', function (): void {
    // Each writer is healthy alone; the manager's cast check refuses costs above its own.
    app()->instance(Hasher::class, new Argon2IdHasher(['memory' => 98304, 'threads' => 1, 'time' => 4]));

    $this->artisan('access:check')
        ->expectsOutputToContain('The Hasher binding makes hashes the `hashed` cast refuses (memory 98304 KiB, time 4, above hashing.argon); bind the Hasher contract to the manager\'s driver.')
        ->assertFailed();
});

it('reports an unknown hashing driver through its own diagnostic', function (): void {
    config()->set('hashing.driver', 'scrypt');
    Hash::forgetDrivers();
    app()->forgetInstance('hash.driver');

    $this->artisan('access:check')
        ->expectsOutputToContain('hashing.driver must be argon2id; the package sets it, so remove the product override.')
        ->expectsOutputToContain('The configured hashing driver cannot be built: Driver [scrypt] not supported.')
        ->assertFailed();
});

it('fails on Argon2id costs below the OWASP baseline', function (array $argon, string $problem): void {
    config()->set('hashing.argon', [...config('hashing.argon'), ...$argon]);
    Hash::forgetDrivers();

    $this->artisan('access:check')->expectsOutputToContain($problem)->assertFailed();
})->with([
    [['memory' => 19455], 'The hash manager driver hashes with memory 19455 KiB and time 2; it must verify a test hash and meet the OWASP baseline of 19456 KiB and 2.'],
    [['time' => 1], 'The hash manager driver hashes with memory 19456 KiB and time 1; it must verify a test hash and meet the OWASP baseline of 19456 KiB and 2.'],
]);

it('accepts the OWASP baseline costs', function (): void {
    config()->set('hashing.argon', ['memory' => 19456, 'threads' => 1, 'time' => 2]);
    Hash::forgetDrivers();

    $this->artisan('access:check')->assertSuccessful();
});

it('fails when Argon2id cannot hash with the configured costs', function (): void {
    config()->set('hashing.argon', [...config('hashing.argon'), 'time' => 0]);
    Hash::forgetDrivers();

    $this->artisan('access:check')->expectsOutputToContain('The hash manager driver cannot hash with Argon2id (build PHP with libargon2 or libsodium, check hashing.argon): Argon2 hashing not supported.')->assertFailed();
});

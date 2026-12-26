<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Feature;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Bootstrap\HandleExceptions;
use LogicException;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Tests\Support\ArchiveConnectionUser;
use Qiick\Access\Tests\Support\OtherTableUser;
use Qiick\Access\Tests\Support\PackageTestCase;
use RuntimeException;

/**
 * The real bootstrap refuses a group member model on another connection than
 * the group tables (issue #27), after every provider has booted, and leaves a
 * product with its own GroupRoleSourceContract alone.
 */
final class GroupMemberConnectionBootPhpUnitTest extends PackageTestCase
{
    private bool $isOwnGroupRoleSourceBound = false;

    private bool $isLazyGroupRoleSourceBound = false;

    /** @var class-string|null */
    private ?string $memberModel = null;

    protected function setUp(): void
    {
        // Each test boots the application itself, after choosing its setup.
    }

    protected function tearDown(): void
    {
        if ($this->app !== null) {
            parent::tearDown();
        }
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('database.connections.archive', ['driver' => 'sqlite', 'database' => ':memory:']);
        $app['config']->set('access.group_member_model', $this->memberModel ?? ArchiveConnectionUser::class);

        if ($this->isLazyGroupRoleSourceBound) {
            // A product factory that needs a request or tenant context.
            $app->bind(GroupRoleSourceContract::class, static fn (): never => throw new LogicException('Resolved at boot.'));
        }

        if ($this->isOwnGroupRoleSourceBound) {
            $app->instance(GroupRoleSourceContract::class, new class implements GroupRoleSourceContract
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
        }
    }

    public function test_boot_fails_once_the_application_has_booted(): void
    {
        // The fixture's boot hook throws a LogicException when the check
        // builds it before every provider has booted.
        Model::clearBootedModels();

        try {
            parent::setUp();
            $this->fail('Boot accepted a member model on the archive connection.');
        } catch (RuntimeException $exception) {
            // The failed bootstrap left its error handlers installed.
            HandleExceptions::flushState($this);
            $this->assertStringContainsString('access.group_member_model ['.ArchiveConnectionUser::class.'] uses the connection [archive]', $exception->getMessage());
        }
    }

    public function test_a_product_group_role_source_keeps_its_own_membership_store(): void
    {
        $this->isOwnGroupRoleSourceBound = true;
        parent::setUp();

        $this->assertTrue($this->app->isBooted());
    }

    public function test_a_product_group_role_source_is_not_built_at_boot(): void
    {
        $this->isLazyGroupRoleSourceBound = true;
        parent::setUp();

        $this->assertTrue($this->app->isBooted());
    }

    public function test_boot_fails_for_a_member_model_on_another_table_than_the_pivot(): void
    {
        $this->memberModel = OtherTableUser::class;

        try {
            parent::setUp();
            $this->fail('Boot accepted a member model on another table than user_group_user.user_id.');
        } catch (RuntimeException $exception) {
            HandleExceptions::flushState($this);
            $this->assertStringContainsString(OtherTableUser::class.'] uses the table [admins], but user_group_user.user_id points at [users]; set access.users_table or the member model to the same table (see docs/adoption.md).', $exception->getMessage());
        }
    }
}

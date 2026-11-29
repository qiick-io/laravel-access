<?php

declare(strict_types=1);

use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Http\Middleware\EnsureTwoFactorIsEnabledMiddleware;

/*
 * Issue #66: a binding that holds a scoped dependency (the actor resolver,
 * a product's scoped TeamContextContract or policy) is scoped itself, so a long-lived
 * worker never carries one scope's dependency into the next.
 */

it('builds the 2FA middleware and the group source from the current scope (#66)', function (): void {
    $teamIds = ['first-organisation', 'second-organisation'];
    app()->scoped(TeamContextContract::class, function () use (&$teamIds): TeamContextContract {
        $teamId = array_shift($teamIds);

        return new class($teamId) implements TeamContextContract
        {
            public function __construct(private readonly string $teamId) {}

            public function currentId(): string
            {
                return $this->teamId;
            }

            public function switchTo(string|int|null $id): void {}
        };
    });

    $firstMiddleware = app(EnsureTwoFactorIsEnabledMiddleware::class);
    $firstGroupSource = app(GroupRoleSourceContract::class);
    app()->forgetScopedInstances();

    expect(app(EnsureTwoFactorIsEnabledMiddleware::class))->not->toBe($firstMiddleware)
        ->and(app(GroupRoleSourceContract::class))->not->toBe($firstGroupSource);
});

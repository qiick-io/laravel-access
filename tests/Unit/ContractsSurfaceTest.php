<?php

declare(strict_types=1);

use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\ApiActorScopeCheckContract;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use Qiick\Access\Contracts\TwoFactorResponderContract;

it('exposes every design §2.2 contract interface', function (string $interface): void {
    expect(interface_exists($interface))->toBeTrue();
})->with([
    ActorResolverContract::class,
    PermissionVocabularyContract::class,
    RoleCatalogContract::class,
    GroupRoleSourceContract::class,
    TeamContextContract::class,
    TwoFactorPolicyContract::class,
    TwoFactorResponderContract::class,
    AuthorizationResponderContract::class,
    ActiveUsersContract::class,
    ApiActorScopeCheckContract::class,
]);

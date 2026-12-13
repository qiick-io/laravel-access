<?php

declare(strict_types=1);

use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Laravel\NoTeamContext;
use Qiick\Access\Laravel\SpatiePermissionVocabulary;
use Qiick\Access\Tests\Support\FakePermissionEnum;

beforeEach(function (): void {
    app()->forgetInstance(PermissionVocabularyContract::class);
});

it('binds NoTeamContext as the default TeamContextContract', function (): void {
    expect(app(TeamContextContract::class))->toBeInstanceOf(NoTeamContext::class)
        ->and(app(TeamContextContract::class)->currentId())->toBeNull();
});

it('binds SpatiePermissionVocabulary when access.permission_enum is set', function (): void {
    config()->set('access.permission_enum', FakePermissionEnum::class);

    $vocabulary = app(PermissionVocabularyContract::class);

    expect($vocabulary)->toBeInstanceOf(SpatiePermissionVocabulary::class)
        ->and($vocabulary->isPermission('can-show-users'))->toBeTrue();
});

it('fails closed when PermissionVocabularyContract is resolved without a configured enum', function (): void {
    config()->set('access.permission_enum', null);

    expect(fn () => app(PermissionVocabularyContract::class))
        ->toThrow(RuntimeException::class);
});

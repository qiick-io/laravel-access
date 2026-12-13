<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Laravel\ReservedRoleNameGuard;
use Qiick\Access\Testing\FakeRoleCatalogService;
use Spatie\Permission\PermissionRegistrar;

/**
 * @param  array<string, mixed>  $attributes
 */
function unsavedRole(array $attributes): Model
{
    return (new class extends Model {})->forceFill($attributes);
}

function reservedRoleNameGuard(bool $isTeamsEnabled, ?RoleCatalogContract $roleCatalog = null): ReservedRoleNameGuard
{
    $registrar = Mockery::mock(PermissionRegistrar::class);
    $registrar->teams = $isTeamsEnabled;
    $registrar->teamsKey = 'organisation_id';

    return new ReservedRoleNameGuard($roleCatalog ?? new FakeRoleCatalogService, $registrar);
}

it('refuses a team-local role with the reserved name under teams', function (): void {
    expect(fn () => reservedRoleNameGuard(true)->assertAllowed(unsavedRole(['name' => 'super-admin', 'organisation_id' => 'org-1'])))
        ->toThrow(RuntimeException::class, 'The role name [super-admin] is reserved');
});

it('refuses the reserved name in any letter case', function (string $name, string $reservedName): void {
    $roleCatalog = Mockery::mock(RoleCatalogContract::class);
    $roleCatalog->shouldReceive('superAdminRoleName')->andReturn($reservedName);

    expect(fn () => reservedRoleNameGuard(true, $roleCatalog)->assertAllowed(unsavedRole(['name' => $name, 'organisation_id' => 'org-1'])))
        ->toThrow(RuntimeException::class, 'is reserved');
})->with([
    'upper-case role' => ['Super-Admin', 'super-admin'],
    'upper-case catalog' => ['super-admin', 'SUPER-ADMIN'],
]);

it('allows the global reserved role, other names, and anything without teams', function (): void {
    reservedRoleNameGuard(true)->assertAllowed(unsavedRole(['name' => 'super-admin', 'organisation_id' => null]));
    reservedRoleNameGuard(true)->assertAllowed(unsavedRole(['name' => 'org-editor', 'organisation_id' => 'org-1']));
    reservedRoleNameGuard(true)->assertAllowed(unsavedRole(['name' => null, 'organisation_id' => 'org-1']));
    // Spatie ignores team columns when teams are off, so the row is global.
    reservedRoleNameGuard(false)->assertAllowed(unsavedRole(['name' => 'super-admin', 'organisation_id' => 'org-1']));

    expect(true)->toBeTrue();
});

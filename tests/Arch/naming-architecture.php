<?php

declare(strict_types=1);

/**
 * This repo's settings for the shared `NamingArchitectureTest.php` (qiick standards).
 *
 * Written once by the sync, never overwritten or checked: it is this repo's own.
 * Package-only rules (Laravel namespace, no Foundation in src/, no App\, @api
 * surface) are in `PackageArchitectureTest.php`.
 */
return [
    'namespace' => 'Qiick\Access',

    'ignoring' => [],

    // Keep established public class names used by products. New interfaces
    // and classes follow the role suffix rules.
    'legacyPublicClassNames' => [
        'Qiick\Access\EffectivePermissionResolver',
        'Qiick\Access\Erasure\AccessEraser',
        'Qiick\Access\Erasure\ErasureReport',
        'Qiick\Access\ExclusiveSuperAdmin',
        'Qiick\Access\Export\AccessExporter',
        'Qiick\Access\GateBefore',
        'Qiick\Access\Laravel\AccessContext',
        'Qiick\Access\Laravel\AccessSchema',
        'Qiick\Access\Laravel\ActorPayloadStamper',
        'Qiick\Access\Laravel\CarriesActorContext',
        'Qiick\Access\Laravel\ContainerActorResolver',
        'Qiick\Access\Laravel\EloquentGroupRoleSource',
        'Qiick\Access\Laravel\NoTeamContext',
        'Qiick\Access\Laravel\SpatiePermissionVocabulary',
        'Qiick\Access\Laravel\SpatieTeamContext',
        'Qiick\Access\Laravel\SpatieTeamQueueBoundary',
        'Qiick\Access\Principals\EloquentPrincipalDirectory',
        'Qiick\Access\Principals\PrincipalCeiling',
        'Qiick\Access\SuperAdminGuard',
        'Qiick\Access\Testing\AssertsGroupTablesSchema',
        'Qiick\Access\Testing\AssertsPrincipalsSchema',
        'Qiick\Access\Testing\AssertsRolesSchema',
        'Qiick\Access\Testing\AssertsSpatieTeamSchema',
        'Qiick\Access\Testing\DirectPermissionCheckScanner',
        'Qiick\Access\Testing\ProbeAbility',
        'Qiick\Access\Testing\ResourcePerimeterScanner',
        'Qiick\Access\Testing\TrustApiGuardInConsole',
    ],

    'suffixes' => [
        // Laravel/ also holds the adapters and boot checks; only the provider
        // takes the ServiceProvider suffix (enforced in PackageArchitectureTest).
    ],

    'controllerPublicMethods' => [],
];

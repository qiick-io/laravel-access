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

    'suffixes' => [
        // Laravel/ also holds the adapters and boot checks; only the provider
        // takes the ServiceProvider suffix (enforced in PackageArchitectureTest).
    ],

    'controllerPublicMethods' => [],
];

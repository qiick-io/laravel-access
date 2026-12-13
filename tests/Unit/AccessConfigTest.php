<?php

declare(strict_types=1);

it('keeps guard classifications and the permission enum in product configuration', function (): void {
    $previous = [];

    foreach (['ACCESS_API_GUARDS' => 'api', 'ACCESS_WEB_GUARDS' => 'filament', 'ACCESS_PERMISSION_ENUM' => 'App\\PermissionEnum'] as $name => $value) {
        $previous[$name] = getenv($name);
        putenv("{$name}={$value}");
    }

    try {
        $defaults = require dirname(__DIR__, 2).'/config/access.php';

        expect($defaults['api_guards'])->toBe([])
            ->and($defaults['web_guards'])->toBe(['web'])
            ->and($defaults['permission_enum'])->toBeNull();
    } finally {
        foreach ($previous as $name => $value) {
            putenv($value === false ? $name : "{$name}={$value}");
        }
    }
});

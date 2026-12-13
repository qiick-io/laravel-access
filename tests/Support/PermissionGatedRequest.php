<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support;

use Illuminate\Http\Request;
use Qiick\Access\Http\Concerns\AuthorizesWithPermissionTrait;

/**
 * Stands in for a product FormRequest using AuthorizesWithPermissionTrait. Also
 * listed in phpstan.neon so the trait is analysed.
 */
final class PermissionGatedRequest extends Request
{
    use AuthorizesWithPermissionTrait;

    public function authorize(): bool
    {
        $this->authorizePermission(FakePermissionEnum::CanEditUsers->value);

        return true;
    }
}

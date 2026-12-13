<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Illuminate\Support\Str;
use InvalidArgumentException;

/** The action and resource scope a product explicitly requests.
 *
 * @api
 */
final readonly class PerimeterRequestData
{
    public function __construct(
        public string $resourceType,
        public string $action,
        public ?string $organisationId,
        public ResourceScopeData $scope,
    ) {
        if ($organisationId !== null && (! Str::isUuid($organisationId) || $organisationId !== strtolower($organisationId))) {
            throw new InvalidArgumentException('Invalid resource boundary.');
        }
    }
}

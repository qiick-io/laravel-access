<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Illuminate\Support\Str;
use InvalidArgumentException;

/** One independent request or grant scope within an explicitly verified boundary.
 *
 * @api
 */
final readonly class ResourceScopeData
{
    public function __construct(
        public string $kind,
        public ?string $publicId = null,
    ) {
        if (($kind === 'boundary') !== ($publicId === null)
            || ($publicId !== null && (! Str::isUuid($publicId) || strtolower($publicId) !== $publicId))) {
            throw new InvalidArgumentException('Invalid resource scope.');
        }
    }
}

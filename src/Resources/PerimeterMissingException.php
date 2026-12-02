<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use LogicException;

/** A registered resource read has no compatible verified perimeter.
 *
 * @api
 */
final class PerimeterMissingException extends LogicException {}

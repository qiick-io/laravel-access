<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/** Approved maintenance-only reasons for an audited, boundary-scoped resource query.
 *
 * @api
 */
enum BypassReasonEnum: string
{
    case Migration = 'migration';
    case Erasure = 'erasure';
    case Maintenance = 'maintenance';
}

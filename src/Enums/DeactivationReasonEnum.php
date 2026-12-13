<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/**
 * Why a principal was deactivated. `Erased` is a GDPR
 * tombstone: such a principal is never reactivated.
 * Deploy readers for a new reason before writing it. Older casts refuse
 * to hydrate an unrecognized reason.
 *
 * @api
 */
enum DeactivationReasonEnum: string
{
    case Offboarded = 'offboarded';
    case Erased = 'erased';
    case Expired = 'expired';
    case Admin = 'admin';
    case OwnerDeactivated = 'owner_deactivated';
}

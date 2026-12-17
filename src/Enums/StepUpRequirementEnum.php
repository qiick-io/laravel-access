<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/**
 * Select the server's assurance policy for an action.
 *
 * @api
 */
enum StepUpRequirementEnum
{
    case Recent;
    case Strong;
    case StrongOrPasswordOnly;
    case FirstFactor;
    case ReplacePasskey;
}

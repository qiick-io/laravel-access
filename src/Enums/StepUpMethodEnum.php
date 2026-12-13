<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/**
 * The verified method recorded on a confirmation.
 *
 * @api
 */
enum StepUpMethodEnum: string
{
    case Passkey = 'passkey';
    case Totp = 'totp';
    case Password = 'password';
    case PasswordAndTotp = 'password_and_totp';
    case IdentityProvider = 'identity_provider';
    case RecoveryCode = 'recovery_code';
}

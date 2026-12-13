<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/**
 * The password policies a product may offer its administrators. They differ
 * only in the minimum length: NIST SP 800-63B-4 forbids composition rules.
 * Strong (15) is the minimum for a password that is the only factor and the
 * fleet default; medium and weak exist for products that already let an
 * administrator choose, and weak (8) is acceptable only with MFA enforced.
 *
 * @api
 */
enum PasswordPolicyEnum: string
{
    case Strong = 'strong';
    case Medium = 'medium';
    case Weak = 'weak';

    /** The minimum length in characters (Unicode code points), never bytes. */
    public function minLength(): int
    {
        return match ($this) {
            self::Strong => 15,
            self::Medium => 12,
            self::Weak => 8,
        };
    }
}

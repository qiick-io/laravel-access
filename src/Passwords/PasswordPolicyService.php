<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Validation\Rules\Password;
use Qiick\Access\Enums\PasswordPolicyEnum;
use Qiick\Access\Rules\CommonPasswordRule;

/**
 * The fleet password rule (NIST SP 800-63B-4): a minimum length, a maximum
 * well above 64 characters, no composition rules, the local blocklist always,
 * and the Have I Been Pwned range check only when the product turns it on.
 * The package registers rule() as Password::defaults(); a product with an
 * administrator setting registers it again with the setting's values.
 *
 * @api
 */
final readonly class PasswordPolicyService
{
    public function __construct(
        private ConfigRepository $config,
        private Translator $translator,
    ) {}

    /**
     * @param  PasswordPolicyEnum|null  $policy  null reads access.passwords.policy
     * @param  bool|null  $isBreachCheckEnabled  null reads access.passwords.breach_check
     */
    public function rule(?PasswordPolicyEnum $policy = null, ?bool $isBreachCheckEnabled = null): Password
    {
        $rule = Password::min(($policy ?? $this->configuredPolicy())->minLength())
            ->max($this->maxLength())
            ->rules([new CommonPasswordRule]);

        return ($isBreachCheckEnabled ?? $this->config->get('access.passwords.breach_check') === true)
            ? $rule->uncompromised()
            : $rule;
    }

    /** The length guidance shown next to a new-password field, in the current locale. */
    public function guidance(?PasswordPolicyEnum $policy = null): string
    {
        // A found key returns its string; the cast only narrows mixed for static analysis.
        return (string) $this->translator->get('access::passwords.guidance', [ // @pest-mutate-ignore:RemoveStringCast
            'min' => ($policy ?? $this->configuredPolicy())->minLength(),
            'max' => $this->maxLength(),
        ]);
    }

    /**
     * An unknown value fails loudly instead of falling back to a weaker policy;
     * access:check names it before a request does.
     */
    public function configuredPolicy(): PasswordPolicyEnum
    {
        $policy = $this->config->get('access.passwords.policy');

        return PasswordPolicyEnum::from(is_string($policy) ? $policy : get_debug_type($policy));
    }

    /**
     * The longest password accepted, in characters. Argon2id reads every byte,
     * so this only bounds the request; NIST asks for at least 64.
     */
    public function maxLength(): int
    {
        return 128;
    }
}

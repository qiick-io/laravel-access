<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Closure;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Contracts\Validation\Factory as ValidationFactory;
use Illuminate\Translation\PotentiallyTranslatedString;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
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
        private ValidationFactory $validation,
        private Hasher $hasher,
    ) {}

    /**
     * NIST SP 800-63B-4 allows fewer than 15 characters only when the password
     * is never the only factor, so medium and weak need the product to declare
     * that every password sign-in requires MFA.
     *
     * @param  PasswordPolicyEnum|null  $policy  null reads access.passwords.policy
     * @param  bool|null  $isBreachCheckEnabled  null reads access.passwords.breach_check
     * @param  bool|null  $isMfaRequired  null reads access.passwords.mfa_required
     *
     * @throws InvalidArgumentException for a policy below strong without required MFA
     */
    public function rule(?PasswordPolicyEnum $policy = null, ?bool $isBreachCheckEnabled = null, ?bool $isMfaRequired = null): Password
    {
        $policy ??= $this->configuredPolicy();

        if ($policy !== PasswordPolicyEnum::Strong && ! ($isMfaRequired ?? $this->config->get('access.passwords.mfa_required') === true)) {
            throw new InvalidArgumentException("The {$policy->value} password policy needs MFA required for every password sign-in; use strong.");
        }

        $rule = Password::min($policy->minLength())
            ->max($this->maxLength())
            ->rules([new CommonPasswordRule, $this->notAHash(...)]);

        return ($isBreachCheckEnabled ?? $this->config->get('access.passwords.breach_check') === true)
            ? $rule->uncompromised()
            : $rule;
    }

    /**
     * Validates a plaintext password against Password::defaults() and hashes it
     * explicitly. Seeders, provisioning and admin writes use it instead of
     * handing the value to the `hashed` cast, which stores a hash-shaped string
     * as it is.
     *
     * @throws ValidationException when the password breaks the policy
     */
    public function validatedHash(#[\SensitiveParameter] string $password): string
    {
        $this->validation->make(['password' => $password], ['password' => ['required', Password::defaults()]])->validate();

        return $this->hasher->make($password);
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
     * The `hashed` cast stores a value that already looks like a hash as it is,
     * so a hash-shaped "password" would skip the policy and hashing entirely.
     *
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    private function notAHash(string $attribute, mixed $value, Closure $fail): void
    {
        if (is_string($value) && password_get_info($value)['algo'] !== null) {
            $fail('access::passwords.hashed')->translate();
        }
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

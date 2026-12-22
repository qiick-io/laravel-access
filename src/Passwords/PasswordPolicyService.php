<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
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
use Qiick\Access\Rules\ContextSpecificPasswordRule;
use Qiick\Access\Rules\NormalizedPasswordRule;

/**
 * The fleet password rule (NIST SP 800-63B-4): a minimum length, a maximum
 * well above 64 characters, no composition rules, the local blocklist and the
 * context-specific words always, and the Have I Been Pwned range check only
 * when the product turns it on.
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
        private AuthFactory $auth,
        private CommonPasswordRule $commonPasswordRule = new CommonPasswordRule,
    ) {}

    /**
     * NIST SP 800-63B-4 allows fewer than 15 characters only when the password
     * is never the only factor, so medium and weak need the product to declare
     * that every password sign-in requires MFA.
     *
     * @param  PasswordPolicyEnum|null  $policy  null reads access.passwords.policy
     * @param  bool|null  $isBreachCheckEnabled  null reads access.passwords.breach_check
     * @param  bool|null  $isMfaRequired  null reads access.passwords.mfa_required
     * @param  list<string>  $contextWords  words the product holds outside config, such as an app name an administrator sets; added to app.name and access.passwords.context_words
     *
     * @throws InvalidArgumentException for a policy below strong without required MFA
     */
    public function rule(?PasswordPolicyEnum $policy = null, ?bool $isBreachCheckEnabled = null, ?bool $isMfaRequired = null, array $contextWords = []): Password
    {
        $policy ??= $this->configuredPolicy();

        if ($policy !== PasswordPolicyEnum::Strong && ! ($isMfaRequired ?? $this->config->get('access.passwords.mfa_required') === true)) {
            throw new InvalidArgumentException("The {$policy->value} password policy needs MFA required for every password sign-in; use strong.");
        }

        $rule = NormalizedPasswordRule::min($policy->minLength())
            ->max($this->maxLength())
            ->rules([$this->commonPasswordRule, $this->contextSpecificRule($contextWords), $this->notAHash(...)]);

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
     * @param  Authenticatable|array<string, mixed>  $account  the password owner (or its email, name and username), never the signed-in user
     *
     * @throws ValidationException when the password breaks the policy
     */
    public function validatedHash(#[\SensitiveParameter] string $password, Authenticatable|array $account = []): string
    {
        $this->validation->make(['password' => $password], ['password' => ['required', $this->forAccount($account)]])->validate();

        return $this->hasher->make($password);
    }

    /**
     * Password::defaults() with the context-specific words of the account whose
     * password is being set, instead of the signed-in user's. A password reset
     * passes the account the broker resolved, an admin edit the edited user,
     * provisioning the new account's attributes. A product rule without the
     * context-specific check is returned as it is.
     *
     * @param  Authenticatable|array<string, mixed>  $account
     */
    public function forAccount(Authenticatable|array $account): Password
    {
        // A clone: a product may register one Password instance, which rules() would change for every later caller.
        $rule = clone Password::defaults();
        /** @var array<array-key, mixed> $customRules Password::rules() stores an array. */
        $customRules = $rule->appliedRules()['customRules'];

        return $rule->rules(array_map(
            static fn (mixed $custom): mixed => $custom instanceof ContextSpecificPasswordRule ? $custom->forAccount($account) : $custom,
            $customRules,
        ));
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
     * The service's name and the product's words are fixed per request; the
     * signed-in user is the account holder on self-service forms. Resets, admin
     * edits and provisioning name the owner through forAccount().
     *
     * @param  list<string>  $contextWords
     */
    private function contextSpecificRule(array $contextWords): ContextSpecificPasswordRule
    {
        /** @var list<string> $configured AccessBootChecks asserts a list of strings. */
        $configured = $this->config->get('access.passwords.context_words');
        $appName = $this->config->get('app.name');

        return new ContextSpecificPasswordRule(
            [...(is_string($appName) ? [$appName] : []), ...$configured, ...$contextWords],
            $this->auth->guard()->user(),
        );
    }

    /**
     * The `hashed` cast stores a value that already looks like a hash as it is,
     * so a hash-shaped "password" would skip the policy and hashing entirely.
     *
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    private function notAHash(string $attribute, #[\SensitiveParameter] mixed $value, Closure $fail): void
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

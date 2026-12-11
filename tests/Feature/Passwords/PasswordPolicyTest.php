<?php

declare(strict_types=1);

use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\ValidationException;
use Qiick\Access\Enums\PasswordPolicyEnum;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Passwords\PasswordPolicyService;
use Qiick\Access\Passwords\PwnedPasswordVerifierService;
use Qiick\Access\Rules\CommonPasswordRule;
use Qiick\Access\Rules\ContextSpecificPasswordRule;
use Qiick\Access\Tests\Support\FakeAuthenticatable;

/*
 * The package's Password::defaults() follows NIST SP 800-63B-4: a length
 * minimum (15 by default), a maximum above 64, no composition rules, the local
 * blocklist always, and the Have I Been Pwned range check only when turned on.
 */

function passesPasswordRule(string $password, ?Password $rule = null): bool
{
    return validator(['password' => $password], ['password' => $rule ?? Password::defaults()])->passes();
}

/** @return list<string> */
function passwordRuleErrors(string $password): array
{
    return validator(['password' => $password], ['password' => Password::defaults()])->errors()->get('password');
}

/** @param array<string, mixed> $data */
function passesWithData(string $password, array $data): bool
{
    return validator([...$data, 'password' => $password], ['password' => Password::defaults()])->passes();
}

beforeEach(function (): void {
    Http::preventStrayRequests();
});

it('registers the strong policy without the breach check as Password::defaults()', function (): void {
    expect(Password::defaults()->appliedRules())->toMatchArray([
        'min' => 15,
        'max' => 128,
        'mixedCase' => false,
        'letters' => false,
        'numbers' => false,
        'symbols' => false,
        'uncompromised' => false,
    ])->and(Password::defaults()->appliedRules()['customRules'][0])->toBeInstanceOf(CommonPasswordRule::class)
        ->and(Password::defaults()->appliedRules()['customRules'][1])->toBeInstanceOf(ContextSpecificPasswordRule::class)
        ->and(config('access.passwords'))->toBe(['policy' => 'strong', 'breach_check' => false, 'mfa_required' => false, 'context_words' => ['qiick']]);
});

it('rejects 14 characters and accepts 15, without composition rules or a network call', function (): void {
    expect(passesPasswordRule('lantern-meadow'))->toBeFalse()
        ->and(passesPasswordRule('lantern-meadows'))->toBeTrue()
        ->and(passesPasswordRule('lanternmeadowss'))->toBeTrue()
        ->and(passesPasswordRule('               '))->toBeTrue();

    Http::assertNothingSent();
});

it('counts the minimum in characters, not bytes', function (): void {
    expect(passesPasswordRule(str_repeat('é', 14)))->toBeFalse()
        ->and(passesPasswordRule(str_repeat('é', 15)))->toBeTrue();
});

it('accepts 64 and more multibyte characters, since Argon2id has no 72-byte limit', function (): void {
    expect(passesPasswordRule(str_repeat('é', 64)))->toBeTrue()
        ->and(passesPasswordRule(str_repeat('🔑', 128)))->toBeTrue()
        ->and(passesPasswordRule(str_repeat('🔑', 129)))->toBeFalse();
});

it('uses the minimum of each policy', function (PasswordPolicyEnum $policy, int $min): void {
    $rule = app(PasswordPolicyService::class)->rule($policy, null, true);

    expect($policy->minLength())->toBe($min)
        ->and(passesPasswordRule(substr(str_repeat('qzx', $min), 0, $min - 1), $rule))->toBeFalse()
        ->and(passesPasswordRule(substr(str_repeat('qzx', $min), 0, $min), $rule))->toBeTrue();
})->with([
    [PasswordPolicyEnum::Strong, 15],
    [PasswordPolicyEnum::Medium, 12],
    [PasswordPolicyEnum::Weak, 8],
]);

it('reads the policy from config when none is given', function (): void {
    config()->set('access.passwords.policy', 'weak');
    config()->set('access.passwords.mfa_required', true);

    expect(Password::defaults()->appliedRules()['min'])->toBe(8)
        ->and(app(PasswordPolicyService::class)->configuredPolicy())->toBe(PasswordPolicyEnum::Weak);
});

it('fails loudly on an unknown policy instead of falling back to a weaker one', function (mixed $policy): void {
    config()->set('access.passwords.policy', $policy);

    expect(fn () => Password::defaults())->toThrow(ValueError::class);
})->with(['lax', null, 15]);

it('rejects a blocklisted password in any case, under every policy, with a translated message', function (PasswordPolicyEnum $policy): void {
    $rule = app(PasswordPolicyService::class)->rule($policy, null, true);

    expect(passesPasswordRule('1q2w3e4r5t6y7u8i', $rule))->toBeFalse()
        ->and(passesPasswordRule('1Q2W3E4R5T6Y7U8I', $rule))->toBeFalse()
        ->and(passwordRuleErrors('1q2w3e4r5t6y7u8i'))->toBe(['This password is too common. Choose a longer phrase that is unique to you.']);

    app()->setLocale('it');

    expect(passwordRuleErrors('1q2w3e4r5t6y7u8i'))->toBe(['Questa password è troppo comune. Scegli una frase più lunga che usi solo tu.']);
})->with(PasswordPolicyEnum::cases());

it('matches numeric blocklist entries, which PHP stores as integer keys', function (): void {
    expect(passesPasswordRule('12345678', app(PasswordPolicyService::class)->rule(PasswordPolicyEnum::Weak, null, true)))->toBeFalse()
        ->and(passesPasswordRule('82615937', app(PasswordPolicyService::class)->rule(PasswordPolicyEnum::Weak, null, true)))->toBeTrue();
});

it('ignores a value that is not a string in the blocklist rule', function (): void {
    $failed = false;
    (new CommonPasswordRule)->validate('password', ['1q2w3e4r5t6y7u8i'], function () use (&$failed): never {
        $failed = true;

        throw new LogicException('not reached');
    });

    expect($failed)->toBeFalse();
});

it('gives the length guidance in English, German and Italian', function (string $locale, string $guidance): void {
    app()->setLocale($locale);

    expect(app(PasswordPolicyService::class)->guidance())->toBe($guidance)
        ->and(app(PasswordPolicyService::class)->guidance(PasswordPolicyEnum::Medium))->toBe(str_replace(' 15 ', ' 12 ', $guidance));
})->with([
    ['en', 'Use at least 15 characters, up to 128. A few unrelated words make a strong password; you do not need symbols or numbers.'],
    ['de', 'Verwende mindestens 15 Zeichen, höchstens 128. Ein paar Wörter ohne Zusammenhang ergeben ein starkes Passwort; Sonderzeichen oder Ziffern brauchst du nicht.'],
    ['it', 'Usa almeno 15 caratteri, fino a 128. Qualche parola senza legame tra loro forma una password forte; non servono simboli o numeri.'],
]);

it('ships every translation key in every locale', function (): void {
    $english = require dirname(__DIR__, 3).'/lang/en/passwords.php';

    foreach (['de', 'it'] as $locale) {
        expect(array_keys(require dirname(__DIR__, 3)."/lang/{$locale}/passwords.php"))->toBe(array_keys($english));
    }
});

it('lets a product replace the default with its own call', function (): void {
    Password::defaults(fn (): Password => app(PasswordPolicyService::class)->rule(PasswordPolicyEnum::Medium, true, true));

    expect(Password::defaults()->appliedRules())->toMatchArray(['min' => 12, 'uncompromised' => true]);
});

it('checks Have I Been Pwned with a padded range request only when turned on', function (): void {
    $password = 'lantern-meadows-river';
    $hash = strtoupper(sha1($password));
    Http::fake([PwnedPasswordVerifierService::RANGE_URL.'*' => Http::response(substr($hash, 5).":42\r\n0000000000000000000000000000000000A:0")]);

    expect(passesPasswordRule($password))->toBeTrue();
    Http::assertNothingSent();

    config()->set('access.passwords.breach_check', true);

    expect(passesPasswordRule($password))->toBeFalse()
        ->and(passesPasswordRule('another-unique-phrase'))->toBeTrue();

    Http::assertSent(fn (Request $request): bool => $request->url() === PwnedPasswordVerifierService::RANGE_URL.substr($hash, 0, 5)
        && $request->hasHeader('Add-Padding', 'true'));
});

it('passes an explicit breach-check choice over the config', function (): void {
    config()->set('access.passwords.breach_check', true);

    expect(app(PasswordPolicyService::class)->rule(null, false)->appliedRules()['uncompromised'])->toBeFalse()
        ->and(app(PasswordPolicyService::class)->rule(null, true)->appliedRules()['uncompromised'])->toBeTrue();

    config()->set('access.passwords.breach_check', 'yes');

    expect(app(PasswordPolicyService::class)->rule()->appliedRules()['uncompromised'])->toBeFalse();
});

it('accepts the password and logs only the status when Have I Been Pwned fails', function (mixed $response, ?int $status): void {
    Log::spy();
    Http::fake([PwnedPasswordVerifierService::RANGE_URL.'*' => $response]);

    expect(passesPasswordRule('lantern-meadows-river', app(PasswordPolicyService::class)->rule(null, true)))->toBeTrue();

    Log::shouldHaveReceived('warning')->once()->with('Pwned Passwords lookup unavailable.', ['http_status' => $status]);
})->with([
    'server error' => [fn () => Http::response('', 503), 503],
    'redirect, not followed' => [fn () => Http::response('', 302, ['Location' => 'https://example.test/']), 302],
    'connection failure' => [fn () => throw new ConnectionException('down'), null],
]);

it('bounds the Have I Been Pwned lookup to three seconds', function (): void {
    $verifier = app(UncompromisedVerifier::class);

    expect((fn (): int => $this->timeout)->call($verifier))->toBe(3);
});

it('ignores lines without a count and binds the bounded verifier', function (): void {
    $password = 'lantern-meadows-river';
    $suffix = substr(strtoupper(sha1($password)), 5);
    Http::fake([PwnedPasswordVerifierService::RANGE_URL.'*' => Http::response("\n{$suffix}\n")]);

    expect(passesPasswordRule($password, app(PasswordPolicyService::class)->rule(null, true)))->toBeTrue()
        ->and(app(UncompromisedVerifier::class))->toBeInstanceOf(PwnedPasswordVerifierService::class);
});

it('refuses a policy below strong unless MFA is required for every password sign-in', function (PasswordPolicyEnum $policy): void {
    $service = app(PasswordPolicyService::class);

    expect(fn () => $service->rule($policy))->toThrow(InvalidArgumentException::class, "The {$policy->value} password policy needs MFA required for every password sign-in; use strong.")
        ->and(fn () => $service->rule($policy, null, false))->toThrow(InvalidArgumentException::class)
        ->and($service->rule($policy, null, true)->appliedRules()['min'])->toBe($policy->minLength());

    config()->set('access.passwords.mfa_required', true);

    expect($service->rule($policy)->appliedRules()['min'])->toBe($policy->minLength())
        ->and(fn () => $service->rule($policy, null, false))->toThrow(InvalidArgumentException::class);
})->with([PasswordPolicyEnum::Medium, PasswordPolicyEnum::Weak]);

it('refuses a hash-shaped password, which the hashed cast would store as it is', function (): void {
    $hash = password_hash('short', PASSWORD_ARGON2ID);

    expect(passwordRuleErrors($hash))->toBe(['The password cannot be a password hash.'])
        // The cast uses the same test, so a prefix alone counts as a hash.
        ->and(passesPasswordRule('$argon2id$-looking-but-not-a-hash'))->toBeFalse()
        ->and(passesPasswordRule('my $argon2id$ passphrase'))->toBeTrue();
});

it('validates and hashes a plaintext password for seeders and admin writes', function (): void {
    $hash = app(PasswordPolicyService::class)->validatedHash('lantern-meadows');

    expect(password_get_info($hash)['algoName'])->toBe('argon2id')
        ->and(password_verify('lantern-meadows', $hash))->toBeTrue()
        ->and(fn () => app(PasswordPolicyService::class)->validatedHash('short'))->toThrow(ValidationException::class)
        ->and(fn () => app(PasswordPolicyService::class)->validatedHash(''))->toThrow(ValidationException::class)
        ->and(fn () => app(PasswordPolicyService::class)->validatedHash(password_hash('short', PASSWORD_ARGON2ID)))->toThrow(ValidationException::class);
});

it('fails boot on invalid password config', function (string $key, mixed $value, string $message): void {
    config()->set($key, $value);

    expect(fn () => app(AccessBootChecks::class)->assert())->toThrow(RuntimeException::class, $message);
})->with([
    ['access.passwords.policy', 'lax', 'access.passwords.policy must be strong, medium or weak.'],
    ['access.passwords.policy', null, 'access.passwords.policy must be strong, medium or weak.'],
    ['access.passwords.policy', 'weak', 'access.passwords.policy weak needs access.passwords.mfa_required true: below 15 characters a password must never be the only factor.'],
    ['access.passwords.policy', 'medium', 'access.passwords.policy medium needs access.passwords.mfa_required true'],
    ['access.passwords.breach_check', 'true', 'access.passwords.breach_check must be a boolean.'],
    ['access.passwords.mfa_required', 1, 'access.passwords.mfa_required must be a boolean.'],
    ['access.passwords.context_words', 'qiick', 'access.passwords.context_words must be a list of strings.'],
    ['access.passwords.context_words', ['qiick', 42], 'access.passwords.context_words must be a list of strings.'],
]);

it('boots a policy below strong when MFA is declared required', function (): void {
    config()->set('access.passwords.policy', 'weak');
    config()->set('access.passwords.mfa_required', true);

    app(AccessBootChecks::class)->assert();

    expect(Password::defaults()->appliedRules()['min'])->toBe(8);
});

it('rejects a password built from the app name or a product word, in any disguise', function (string $password): void {
    config()->set('app.name', 'Harbour Watch');
    config()->set('access.passwords.context_words', ['qiick', 'Superadmin']);

    expect(passesPasswordRule($password))->toBeFalse();
})->with([
    'the configured default' => ['qiick-lantern-meadows'],
    'the app name' => ['HarbourWatch2026river'],
    'the app name with separators' => ['harbour_watch-2026-river'],
    'an inserted digit' => ['Su9peradmin-lantern-river'],
    'letter substitutions' => ['5uper@dm1n-lantern-river'],
    'substitutions with separators' => ['5up-er@dm1n-lantern'],
    'symbol substitutions' => ['$uper@dm!n-lantern-river'],
    'more substitutions' => ['q11ck-l4ntern-m3adows'],
    '3 for e' => ['sup3radmin-lantern-river'],
    '7 for t' => ['harbourwa7ch-lantern-river'],
    'upper case' => ['LANTERN-QIICK-MEADOWS'],
]);

it('rejects the account email local part, name and username from the validated data', function (array $data, string $password): void {
    expect(passesWithData($password, $data))->toBeFalse()
        ->and(passesWithData('lantern-meadows-river', $data))->toBeTrue();
})->with([
    'email local part' => [['email' => 'ada.lovelace@example.test'], 'ada.lovelace-2026!'],
    'one part of the email' => [['email' => 'ada.lovelace@example.test'], 'lovelace-lantern-river'],
    'full name' => [['name' => 'Ada Lovelace'], 'AdaLovelace-lantern'],
    'one part of the name' => [['name' => 'Ada Lovelace'], 'l0velace-lantern-river'],
    '1 for l' => [['name' => 'Ada Lovelace'], '1ovelace-lantern-river'],
    'a joined name of exactly four letters' => [['name' => 'Jo Li'], 'joli-lantern-river'],
    'a product word next to account data' => [['name' => 'Ada Lovelace'], 'qiick-lantern-meadows'],
    'username' => [['username' => 'analytical'], 'analytical-engine-2026'],
]);

it('rejects the signed-in account words on a form without them, such as a password change', function (): void {
    $account = new class extends FakeAuthenticatable
    {
        public string $email = 'grace.hopper@example.test';

        public string $name = 'Grace Hopper';
    };
    auth()->guard()->setUser($account);

    expect(passesPasswordRule('hopper-lantern-meadows'))->toBeFalse()
        ->and(passesPasswordRule('grace-hopper-lantern'))->toBeFalse()
        ->and(passesPasswordRule('lantern-meadows-river'))->toBeTrue();
});

it('accepts passphrases with short words, the email domain or no context word', function (): void {
    config()->set('access.passwords.context_words', ['qiick', 'max', 'IT']);
    $data = ['email' => 'jo@lantern.test', 'name' => 'Al Bo', 'username' => ['not', 'a', 'string']];

    expect((new ContextSpecificPasswordRule([]))->minimumWordLength())->toBe(4)
        ->and(passesWithData('maximum-it-river-jo-bo-al', $data))->toBeTrue()
        ->and(passesWithData('lantern-meadows-river', $data))->toBeTrue()
        ->and(passesWithData('quick-lantern-meadows', $data))->toBeTrue()
        ->and(passesWithData('lantern-meadows-river', ['email' => 'lantern@example.test']))->toBeFalse();

    $failed = false;
    (new ContextSpecificPasswordRule(['qiick']))->validate('password', ['qiick'], function () use (&$failed): never {
        $failed = true;

        throw new LogicException('not reached');
    });

    expect($failed)->toBeFalse();
});

it('adds the words a product passes, such as an app name an administrator set', function (): void {
    $rule = app(PasswordPolicyService::class)->rule(null, null, null, ['Office Watch']);

    expect(passesPasswordRule('office_watch-2026-river', $rule))->toBeFalse()
        ->and(passesPasswordRule('office_watch-2026-river'))->toBeTrue();
});

it('gives the context-specific error in English, German and Italian', function (string $locale, string $message): void {
    app()->setLocale($locale);

    expect(passwordRuleErrors('qiick-lantern-meadows'))->toBe([$message]);
})->with([
    ['en', 'This password is built from a word tied to this service or your account. Choose a phrase that is unique to you.'],
    ['de', 'Dieses Passwort enthält ein Wort, das zu diesem Dienst oder deinem Konto gehört. Wähle eine Phrase, die nur du verwendest.'],
    ['it', 'Questa password contiene una parola legata a questo servizio o al tuo account. Scegli una frase che usi solo tu.'],
]);

it('checks the account words a writer passes to validatedHash()', function (): void {
    $service = app(PasswordPolicyService::class);

    expect(fn () => $service->validatedHash('lovelace-lantern-river', ['name' => 'Ada Lovelace']))->toThrow(ValidationException::class)
        ->and(fn () => $service->validatedHash('short', ['password' => 'lantern-meadows-river']))->toThrow(ValidationException::class)
        ->and(password_verify('lantern-meadows-river', $service->validatedHash('lantern-meadows-river', ['name' => 'Ada Lovelace'])))->toBeTrue();
});

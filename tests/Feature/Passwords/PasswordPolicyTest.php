<?php

declare(strict_types=1);

use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Translation\PotentiallyTranslatedString;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\ValidationException;
use Qiick\Access\Enums\PasswordPolicyEnum;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Passwords\PasswordPolicyService;
use Qiick\Access\Passwords\PwnedPasswordVerifierService;
use Qiick\Access\Rules\CommonPasswordRule;
use Qiick\Access\Rules\ContextSpecificPasswordRule;
use Qiick\Access\Rules\NormalizedPasswordRule;
use Qiick\Access\Tests\Support\FakeAuthenticatable;

it('marks password validation arguments as sensitive', function (string $class, string $method): void {
    $password = (new ReflectionMethod($class, $method))->getParameters()[1];

    expect($password->getAttributes(SensitiveParameter::class))->toHaveCount(1);
})->with([
    [CommonPasswordRule::class, 'validate'],
    [ContextSpecificPasswordRule::class, 'validate'],
    [NormalizedPasswordRule::class, 'passes'],
    [PasswordPolicyService::class, 'notAHash'],
]);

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

it('reuses the immutable password blocklist within the application', function (): void {
    $rules = Password::defaults()->appliedRules()['customRules'];

    expect(Password::defaults()->appliedRules()['customRules'][0])->toBe($rules[0]);
});

it('rejects 14 characters and accepts 15, without composition rules or a network call', function (): void {
    expect(passesPasswordRule('lantern-meadow'))->toBeFalse()
        ->and(passesPasswordRule('lantern-meadows'))->toBeTrue()
        ->and(passesPasswordRule('lanternmeadowss'))->toBeTrue()
        ->and(passesPasswordRule('lantern  meadow'))->toBeTrue();

    Http::assertNothingSent();
});

it('counts the minimum in characters, not bytes', function (): void {
    expect(passesPasswordRule(str_repeat('é', 14)))->toBeFalse()
        ->and(passesPasswordRule(str_repeat('é', 15)))->toBeTrue();
});

it('counts entered code points when compatibility characters expand', function (): void {
    expect(passwordRuleErrors("\u{FDFA}"))->toContain('The password field must be at least 15 characters.')
        ->and(passesPasswordRule(str_repeat("\u{FB03}", 5)))->toBeFalse()
        ->and(passesPasswordRule(str_repeat("\u{FB03}", 128)))->toBeTrue();
});

it('counts entered code points when combining sequences compose', function (): void {
    $combiningSequence = "e\u{0301}";

    expect(passesPasswordRule(str_repeat($combiningSequence, 7)))->toBeFalse()
        ->and(passesPasswordRule(str_repeat($combiningSequence, 7).'x'))->toBeTrue()
        ->and(passesPasswordRule(str_repeat($combiningSequence, 64)))->toBeTrue()
        ->and(passwordRuleErrors(str_repeat($combiningSequence, 64).'x'))->toContain('The password field must not be greater than 128 characters.');
});

it('preserves Laravel field messages and the configured maximum on reused rules', function (): void {
    $rule = Password::defaults();
    $validator = validator(
        ['password' => "\u{FDFA}"],
        ['password' => $rule],
        ['password.min' => 'Enter at least :min characters for :attribute.'],
        ['password' => 'the new password'],
    );

    expect($validator->errors()->first('password'))->toBe('Enter at least 15 characters for the new password.')
        ->and(passesPasswordRule(str_repeat("\u{FB03}", 128), $rule))->toBeTrue()
        ->and(passesPasswordRule(str_repeat("\u{FB03}", 129), $rule))->toBeFalse()
        ->and(passesPasswordRule(str_repeat("\u{FB03}", 129), $rule->max(0)))->toBeTrue();
});

it('checks the normalised blocklist and rejects malformed Unicode', function (): void {
    expect(passwordRuleErrors('ｐasswordpassword'))->toContain(__('access::passwords.common'))
        ->and(passesPasswordRule("lantern-meadows-\xFF"))->toBeFalse()
        ->and(validator(['password' => 123456789012345], ['password' => Password::defaults()])->passes())->toBeFalse();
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

it('refuses a password of nothing but whitespace', function (string $password): void {
    expect(passwordRuleErrors($password))->toBe(['The password field is required.'])
        ->and(fn () => app(PasswordPolicyService::class)->validatedHash($password))->toThrow(ValidationException::class);
})->with([
    'spaces' => [str_repeat(' ', 15)],
    'no-break spaces' => [str_repeat("\u{00A0}", 15)],
    'ideographic spaces' => [str_repeat("\u{3000}", 15)],
]);

it('does not count invisible characters towards the minimum', function (string $character): void {
    $tooShort = 'The password field must be at least 15 characters.';

    expect(passwordRuleErrors(str_repeat($character, 15)))->toBe([$tooShort])
        ->and(passwordRuleErrors('lantern'.$character.'-meadow'))->toBe([$tooShort])
        // Allowed inside a password that is long enough without them.
        ->and(passesPasswordRule('lantern'.$character.'-meadows'))->toBeTrue()
        // They do not hide a password of spaces either.
        ->and(passwordRuleErrors(str_repeat(' ', 15).$character))->toBe(['The password field is required.']);
})->with([
    'control character' => ["\u{0007}"],
    'soft hyphen' => ["\u{00AD}"],
    'combining grapheme joiner' => ["\u{034F}"],
    'hangul choseong filler' => ["\u{115F}"],
    'hangul jungseong filler' => ["\u{1160}"],
    'khmer inherent vowels' => ["\u{17B4}\u{17B5}"],
    'mongolian variation selectors' => ["\u{180B}\u{180F}"],
    'zero width space' => ["\u{200B}"],
    'zero width non-joiner' => ["\u{200C}"],
    'word joiner' => ["\u{2060}"],
    'braille blank' => ["\u{2800}"],
    'hangul filler' => ["\u{3164}"],
    'variation selectors' => ["\u{FE00}\u{FE0F}"],
    'byte order mark' => ["\u{FEFF}"],
    'half-width hangul filler' => ["\u{FFA0}"],
    'supplementary variation selectors' => ["\u{E0100}\u{E01EF}"],
]);

it('counts invisible characters towards the maximum, which bounds the request', function (): void {
    expect(passesPasswordRule('lantern-meadows'.str_repeat("\u{200B}", 113)))->toBeTrue()
        ->and(passwordRuleErrors('lantern-meadows'.str_repeat("\u{200B}", 114)))->toBe(['The password field must not be greater than 128 characters.']);
});

it('accepts a random numeric password whose digits resemble a short name', function (string $password): void {
    expect(passesWithData($password, ['email' => 'lisa.rossi@example.test', 'name' => 'Lisa Rossi']))->toBeTrue()
        ->and(passesWithData('L1sa-2026-2027-!!', ['name' => 'Lisa Rossi']))->toBeFalse();
})->with(['48291147561925384756', '9482-1715-0463-8274-11', '48291915427362850937']);

it('rejects an account name spelled only with digits and symbols', function (string $password, string $name): void {
    expect(passesWithData($password, ['name' => $name]))->toBeFalse();
})->with([
    'repeated and broken off' => ['115411541154115', 'Lisa Rossi'],
    'with a year' => ['1154-2026-2027-!!', 'Lisa Rossi'],
    'digits before and after' => ['2026202711542026', 'Lisa Rossi'],
    'separators inside the word' => ['1-1-5-4-1-1-5-4', 'Lisa Rossi'],
    'symbols as letters' => ['!!$@-2026-2027-', 'Lisa Rossi'],
    'another name' => ['0770077007700770', 'Otto'],
]);

it('accepts a passphrase with spaces around and between its words', function (): void {
    expect(passesPasswordRule(' lantern meadows river '))->toBeTrue();
});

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
    $password = 'ｌantern-meadows-river';
    $hash = strtoupper(sha1('lantern-meadows-river'));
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

it('rejects a password that is a context word in disguise, with every derivative composed', function (string $password): void {
    config()->set('app.name', 'Harbour Watch');
    config()->set('access.passwords.context_words', ['qiick', 'Superadmin']);

    expect(passesPasswordRule($password))->toBeFalse();
})->with([
    'the configured default with a year' => ['Qiick-2026-2027!'],
    'the app name with separators' => ['harbour_watch 2026'],
    'upper case and symbols around it' => ['!!SUPERADMIN-2026!!'],
    'a digit inserted inside the word' => ['Su9peradmin-2026-!'],
    '4 and @ for a, 3 for e' => ['sup3r@dm1n-4-2026'],
    '1 and ! for i' => ['Q1!ck-2026-2027-!!'],
    '0 for o, 7 for t' => ['H4rb0ur-Wa7ch-2026'],
    '$ for s' => ['$uperadmin-2026-!!'],
    'substitution, inserted digit, separator and case together' => ['5U-p3r9@DM!n#2026'],
    'an inserted digit that is itself a substitution character' => ['Super0admin-2026-!!'],
    'the word repeated with separators' => ['qiick-qiick-qiick'],
    'the word repeated with a year' => ['Qiick2026!Qiick2026!'],
    'the word repeated without separators' => ['harbourwatchharbourwatch'],
    'full-width letters' => ['ＱＩＩＣＫ-2026-2027'],
]);

it('accepts passphrases that only contain a context word or span two words', function (string $password, array $data): void {
    config()->set('app.name', 'Harbour Watch');

    expect(passesWithData($password, $data))->toBeTrue();
})->with([
    'a word embedded in a longer word' => ['Willow-copper-orbit', ['name' => 'Will Smith']],
    'a word spanning two unrelated words' => ['coral anemone cedar orbit', ['name' => 'Lane']],
    'the app name next to other words' => ['harbour-watch-lantern-river', []],
    'the product word next to other words' => ['qiick-lantern-meadows', []],
    'short words and the email domain' => ['max-it-lantern-test', ['email' => 'jo@lantern.test', 'name' => 'Al Bo', 'username' => ['not', 'a', 'string']]],
    'a zero local part never falls back to the domain' => ['lantern-2026-river', ['email' => '0@lantern.test']],
    'a repeated word that breaks off' => ['qiick-qiick-qii-9', []],
    'the end of the word repeated' => ['qiick-ick-ick-2026', []],
    'a near miss' => ['quick-2026-2027-!!', []],
    'a short name part on its own' => ['Bo-2026-2027-!!!!', ['name' => 'Al Bo']],
]);

it('rejects the account email local part, name and username', function (array $data, string $password): void {
    expect(passesWithData($password, $data))->toBeFalse()
        ->and(passesWithData('lantern-meadows-river', $data))->toBeTrue();
})->with([
    'email local part' => [['email' => 'ada.lovelace@example.test'], 'Ada.Lovelace-2026!'],
    'whole email' => [['email' => 'ada.lovelace@example.test'], 'ada.lovelace@example.test'],
    'whole email with digits' => [['email' => 'nobody@none.test'], 'Nobody@none.test1'],
    'one part of the email' => [['email' => 'ada.lovelace@example.test'], 'lovelace-2026-2027'],
    'full name' => [['name' => 'Ada Lovelace'], 'AdaLovelace-2026'],
    'one part of the name, 1 for l' => [['name' => 'Ada Lovelace'], '1ove!ace-2026-2027'],
    'a joined name of exactly four letters' => [['name' => 'Jo Li'], 'Jo-Li-2026-2027-!!'],
    'username' => [['username' => 'analytical'], 'analytical-2026-!!'],
    'the first part of the name' => [['name' => 'Grace Hopper'], 'Grace-2026-2027!'],
    'a combining accent against a precomposed one' => [['name' => "Ren\u{00E9}e Dubois"], "rene\u{0301}e-2026-2027"],
]);

it('rejects the signed-in account words on a form without them, such as a password change', function (): void {
    auth()->guard()->setUser(new class extends FakeAuthenticatable
    {
        public string $name = 'Grace Hopper';
    });

    expect(passesPasswordRule('Hopper-2026-2027!'))->toBeFalse()
        ->and(passesPasswordRule('lantern-meadows-river'))->toBeTrue();
});

it('checks the password owner given to forAccount() instead of the signed-in admin', function (): void {
    auth()->guard()->setUser(new class extends FakeAuthenticatable
    {
        public string $name = 'Grace Hopper';
    });
    $owner = new class extends FakeAuthenticatable
    {
        public string $email = 'ada.lovelace@example.test';
    };
    $rule = app(PasswordPolicyService::class)->forAccount($owner);

    expect(passesPasswordRule('lovelace-2026-2027', $rule))->toBeFalse()
        ->and(passesPasswordRule('Hopper-2026-2027!', $rule))->toBeTrue()
        ->and(passesPasswordRule('lantern-meadows-river', $rule))->toBeTrue()
        ->and(passesPasswordRule('Qiick-2026-2027!', $rule))->toBeFalse()
        ->and($rule->appliedRules()['customRules'][0])->toBeInstanceOf(CommonPasswordRule::class);
});

it('builds a new rule per owner without changing a registered Password instance', function (): void {
    $registered = app(PasswordPolicyService::class)->rule();
    Password::defaults($registered);
    $service = app(PasswordPolicyService::class);
    $ada = $service->forAccount(['name' => 'Ada Lovelace']);
    $grace = $service->forAccount(['name' => 'Grace Hopper']);

    expect($ada)->not->toBe($registered)->and($grace)->not->toBe($ada)
        ->and(passesPasswordRule('Lovelace-2026-2027', $ada))->toBeFalse()
        ->and(passesPasswordRule('Hopper-2026-2027!', $ada))->toBeTrue()
        ->and(passesPasswordRule('Hopper-2026-2027!', $grace))->toBeFalse()
        ->and(passesPasswordRule('Lovelace-2026-2027', $grace))->toBeTrue()
        ->and(passesPasswordRule('Lovelace-2026-2027', $registered))->toBeTrue()
        ->and(passesPasswordRule('Hopper-2026-2027!', Password::defaults()))->toBeTrue();
});

it('uses only the explicit owner, never other fields of the validated data', function (): void {
    $data = ['password' => 'Willow-2026-2027!', 'name' => 'Willow Smith'];

    expect(validator($data, ['password' => app(PasswordPolicyService::class)->forAccount(['name' => 'Ada Lovelace'])])->passes())->toBeTrue()
        ->and(validator($data, ['password' => Password::defaults()])->passes())->toBeFalse()
        ->and(validator([...$data, 'password' => 'Lovelace-2026-2027'], ['password' => app(PasswordPolicyService::class)->forAccount(['name' => 'Ada Lovelace'])])->passes())->toBeFalse();
});

it('leaves a product rule without the context-specific check as it is', function (): void {
    Password::defaults(fn (): Password => Password::min(15)->rules([new CommonPasswordRule]));

    expect(app(PasswordPolicyService::class)->forAccount(['name' => 'Ada Lovelace'])->appliedRules()['customRules'])
        ->toHaveCount(1)->each->toBeInstanceOf(CommonPasswordRule::class);
});

it('bounds the password, the account values and their parts', function (): void {
    $rule = new ContextSpecificPasswordRule(['qiick']);
    $passes = function (mixed $password, array $data = []) use ($rule): bool {
        $failed = false;
        $rule->setData($data)->validate('password', $password, function () use (&$failed): PotentiallyTranslatedString {
            $failed = true;

            return new PotentiallyTranslatedString('', app('translator'));
        });

        return ! $failed;
    };
    $sixtyFourLetters = str_repeat('q', 60).'zxyw';
    $paddedTo255Bytes = 'Lovelace '.str_repeat('x', 246);
    $name = 'Anna Bert Carl Dora Emil';

    expect([$rule->minimumWordLength(), $rule->maxPasswordLength(), $rule->maxAccountValueLength(), $rule->maxAccountValueParts(), $rule->maxAccountValueBytes()])->toBe([4, 256, 64, 4, 255])
        ->and($passes('qiick'.str_repeat('!', 251)))->toBeFalse()
        ->and($passes('qiick'.str_repeat('!', 252)))->toBeTrue()
        // A word over the cap is skipped, never cut, so its prefix is no word of its own.
        ->and($passes($sixtyFourLetters.'-2026', ['username' => $sixtyFourLetters]))->toBeFalse()
        ->and($passes($sixtyFourLetters.'v-2026', ['username' => $sixtyFourLetters.'v']))->toBeTrue()
        ->and($passes($sixtyFourLetters.'-2026', ['username' => $sixtyFourLetters.'v']))->toBeTrue()
        ->and($passes('lovelace-2026', ['email' => 'ada.'.$sixtyFourLetters.'v@example.test']))->toBeTrue()
        ->and($passes('ada-lovelace-2026', ['email' => 'ada.lovelace@'.str_repeat('x', 230).'.test']))->toBeFalse()
        // The byte bound applies to the raw value, before any normalisation.
        ->and(strlen($paddedTo255Bytes))->toBe(255)
        ->and($passes('lovelace-2026', ['name' => $paddedTo255Bytes]))->toBeFalse()
        ->and($passes('lovelace-2026', ['name' => $paddedTo255Bytes.'x']))->toBeTrue()
        ->and($passes('dora-2026', ['name' => $name]))->toBeFalse()
        ->and($passes('emil-2026', ['name' => $name]))->toBeTrue()
        ->and($passes("qiick\xFF"))->toBeFalse()
        ->and($passes(['qiick']))->toBeTrue();
});

it('adds the words a product passes, such as an app name an administrator set', function (): void {
    $rule = app(PasswordPolicyService::class)->rule(null, null, null, ['Office Watch']);

    expect(passesPasswordRule('office_watch-2026-!', $rule))->toBeFalse()
        ->and(passesPasswordRule('office_watch-2026-!'))->toBeTrue();
});

it('gives the context-specific error in English, German and Italian', function (string $locale, string $message): void {
    app()->setLocale($locale);

    expect(passwordRuleErrors('Qiick-2026-2027!'))->toBe([$message]);
})->with([
    ['en', 'This password is built from a word tied to this service or your account. Choose a phrase that is unique to you.'],
    ['de', 'Dieses Passwort enthält ein Wort, das zu diesem Dienst oder deinem Konto gehört. Wähle eine Phrase, die nur du verwendest.'],
    ['it', 'Questa password contiene una parola legata a questo servizio o al tuo account. Scegli una frase che usi solo tu.'],
]);

it('checks the password owner a writer passes to validatedHash(), never the signed-in user', function (): void {
    $service = app(PasswordPolicyService::class);
    auth()->guard()->setUser(new class extends FakeAuthenticatable
    {
        public string $name = 'Grace Hopper';
    });

    expect(fn () => $service->validatedHash('lovelace-2026-2027', ['name' => 'Ada Lovelace']))->toThrow(ValidationException::class)
        ->and(password_verify('Hopper-2026-2027!', $service->validatedHash('Hopper-2026-2027!', ['name' => 'Ada Lovelace'])))->toBeTrue()
        ->and(password_verify('lantern-meadows-river', $service->validatedHash('lantern-meadows-river')))->toBeTrue();
});

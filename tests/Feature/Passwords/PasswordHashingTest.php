<?php

declare(strict_types=1);

use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Hashing\HashManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Passwords\Argon2IdHasher;
use Qiick\Access\Tests\Support\SpatieUser;

/*
 * New hashes are Argon2id. Legacy bcrypt hashes still verify and are replaced
 * with Argon2id on the next successful sign-in; nothing else ever verifies.
 */

beforeEach(function (): void {
    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email');
        $table->string('password');
    });
    config()->set('auth.providers.users.model', SpatieUser::class);
});

afterEach(function (): void {
    Schema::dropIfExists('users');
});

it('hashes new passwords with Argon2id and Laravel\'s cost parameters', function (): void {
    $hash = Hash::make('lantern-meadows');

    expect(config('hashing.driver'))->toBe('argon2id')
        ->and(Hash::driver())->toBeInstanceOf(Argon2IdHasher::class)
        ->and(Hash::info($hash))->toMatchArray([
            'algoName' => 'argon2id',
            'options' => ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1],
        ])
        ->and(Hash::check('lantern-meadows', $hash))->toBeTrue()
        ->and(Hash::check('lantern-meadow', $hash))->toBeFalse();
});

it('hashes and verifies more than 72 bytes in full', function (): void {
    $password = str_repeat('é', 64);
    $hash = Hash::make($password);

    expect(Hash::check($password, $hash))->toBeTrue()
        ->and(Hash::check(str_repeat('é', 63).'e', $hash))->toBeFalse();
});

it('verifies a legacy bcrypt hash even with hashing.argon.verify on, and marks it for rehash', function (): void {
    config()->set('hashing.argon.verify', true);
    app()->forgetInstance('hash');
    Hash::clearResolvedInstances();
    $legacy = password_hash('lantern-meadows', PASSWORD_BCRYPT);

    expect(Hash::check('lantern-meadows', $legacy))->toBeTrue()
        ->and(Hash::check('lantern-meadowz', $legacy))->toBeFalse()
        ->and(Hash::needsRehash($legacy))->toBeTrue()
        ->and(Hash::needsRehash(Hash::make('lantern-meadows')))->toBeFalse();
});

it('never verifies another algorithm, an empty hash or a plain string', function (?string $hash): void {
    expect(Hash::check('lantern-meadows', $hash))->toBeFalse();
})->with([
    'argon2i' => fn (): string => password_hash('lantern-meadows', PASSWORD_ARGON2I),
    'md5-crypt' => fn (): string => crypt('lantern-meadows', '$1$saltsalt$'),
    'plain' => 'lantern-meadows',
    'empty' => '',
    'null' => null,
]);

it('refuses to store a bcrypt hash through the hashed cast, so there is no downgrade path', function (): void {
    expect(Hash::verifyConfiguration(password_hash('lantern-meadows', PASSWORD_BCRYPT)))->toBeFalse()
        ->and(Hash::verifyConfiguration(Hash::make('lantern-meadows')))->toBeTrue();
});

it('rehashes a legacy bcrypt password to Argon2id on the next successful sign-in', function (): void {
    DB::table('users')->insert(['email' => 'ada@example.test', 'password' => password_hash('lantern-meadows', PASSWORD_BCRYPT)]);

    expect(Auth::attempt(['email' => 'ada@example.test', 'password' => 'wrong-lantern-meadows']))->toBeFalse()
        ->and(Hash::info((string) DB::table('users')->value('password'))['algoName'])->toBe('bcrypt')
        ->and(Auth::attempt(['email' => 'ada@example.test', 'password' => 'lantern-meadows']))->toBeTrue();

    $stored = (string) DB::table('users')->value('password');

    expect(Hash::info($stored)['algoName'])->toBe('argon2id')
        ->and(Hash::check('lantern-meadows', $stored))->toBeTrue();
});

it('refuses a legacy bcrypt match on more than 72 bytes or with a NUL byte, so only a complete secret migrates', function (string $stored, string $submitted): void {
    $legacy = password_hash($stored, PASSWORD_BCRYPT);
    DB::table('users')->insert(['email' => 'ada@example.test', 'password' => $legacy]);

    expect(password_verify($submitted, $legacy))->toBeTrue()
        ->and(Hash::check($submitted, $legacy))->toBeFalse()
        ->and(Auth::attempt(['email' => 'ada@example.test', 'password' => $submitted]))->toBeFalse()
        ->and(DB::table('users')->value('password'))->toBe($legacy);
})->with([
    'the original, 80 bytes' => [str_repeat('lantern-meadows-', 5), str_repeat('lantern-meadows-', 5)],
    'the original, 73 bytes' => [str_repeat('a', 73), str_repeat('a', 73)],
    'a typo after byte 72' => [str_repeat('lantern-meadows-', 5), str_repeat('lantern-meadows-', 4).'lantern-TYPO'],
    'a NUL byte' => ['lantern', "lantern\0meadows"],
]);

it('migrates a legacy bcrypt password of exactly 72 bytes', function (): void {
    $password = str_repeat('a', 72);
    DB::table('users')->insert(['email' => 'ada@example.test', 'password' => password_hash($password, PASSWORD_BCRYPT)]);

    expect(Auth::attempt(['email' => 'ada@example.test', 'password' => $password]))->toBeTrue()
        ->and(Hash::info((string) DB::table('users')->value('password'))['algoName'])->toBe('argon2id');
});

it('stores Argon2id on a forced rehash after a valid legacy match', function (): void {
    DB::table('users')->insert(['email' => 'ada@example.test', 'password' => password_hash('lantern-meadows', PASSWORD_BCRYPT)]);
    config()->set('hashing.rehash_on_login', false);

    expect(Auth::attempt(['email' => 'ada@example.test', 'password' => 'lantern-meadows']))->toBeTrue()
        ->and(Hash::info((string) DB::table('users')->value('password'))['algoName'])->toBe('bcrypt');

    Auth::logoutOtherDevices('lantern-meadows');
    $stored = (string) DB::table('users')->value('password');

    expect(Hash::info($stored)['algoName'])->toBe('argon2id')
        ->and(Hash::check('lantern-meadows', $stored))->toBeTrue();
});

it('replaces a driver and a Hasher contract resolved before the package', function (): void {
    app()->singleton('hash', function ($app): HashManager {
        $manager = new HashManager($app);
        $app->instance('hash.driver', $manager->driver());

        return $manager;
    });
    app()->forgetInstance('hash');
    Hash::clearResolvedInstances();

    expect(app('hash')->driver())->toBeInstanceOf(Argon2IdHasher::class)
        ->and(app(Hasher::class))->toBeInstanceOf(Argon2IdHasher::class);
});

it('fills a partly published hashing.argon with Laravel\'s costs, not the bare hasher defaults', function (mixed $published, array $expected): void {
    config()->set('hashing.argon', $published);
    config()->set('hashing.driver', 'bcrypt');

    (new AccessServiceProvider(app()))->register();

    expect(config('hashing.argon'))->toBe($expected)
        ->and(config('hashing.driver'))->toBe('argon2id');
})->with([
    'partial' => [['memory' => 32768, 'verify' => true], ['memory' => 32768, 'threads' => 1, 'time' => 4, 'verify' => true]],
    'missing' => [null, ['memory' => 65536, 'threads' => 1, 'time' => 4]],
]);

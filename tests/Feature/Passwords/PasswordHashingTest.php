<?php

declare(strict_types=1);

use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Hashing\HashManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Passwords\Argon2IdHasher;
use Qiick\Access\Passwords\PasswordPolicyService;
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

it('uses NFKC bytes for new Argon2id hashes and accepts equivalent Unicode spellings', function (): void {
    $normalized = 'Café-lantern-meadows';
    $submitted = "Ｃafe\u{0301}-lantern-meadows";
    $hash = app(PasswordPolicyService::class)->validatedHash($submitted);

    expect(password_verify($normalized, $hash))->toBeTrue()
        ->and(password_verify($submitted, $hash))->toBeFalse()
        ->and(Hash::check($submitted, $hash))->toBeTrue()
        ->and(Hash::check('Ｃafe-lantern-meadows', $hash))->toBeFalse()
        ->and(Hash::needsRehash($hash))->toBeFalse();
});

it('signs into mixed bcrypt and Argon2id accounts and upgrades raw beta passwords once', function (): void {
    $raw = 'ｌantern-meadows-river';
    $normalized = 'lantern-meadows-river';
    $current = Hash::make($normalized);
    $legacy = [
        'bcrypt@example.test' => password_hash($raw, PASSWORD_BCRYPT),
        'beta@example.test' => password_hash($raw, PASSWORD_ARGON2ID, Hash::info($current)['options']),
    ];
    $storedHash = static fn (string $email): string => (string) DB::table('users')->where('email', $email)->value('password');
    DB::table('users')->insert(['email' => 'current@example.test', 'password' => $current]);

    foreach ($legacy as $email => $hash) {
        DB::table('users')->insert(['email' => $email, 'password' => $hash]);
    }

    expect(Auth::attempt(['email' => 'current@example.test', 'password' => $raw]))->toBeTrue()
        ->and($storedHash('current@example.test'))->toBe($current);
    Auth::logout();

    foreach ($legacy as $email => $hash) {
        expect(Auth::attempt(['email' => $email, 'password' => $normalized.'-typo']))->toBeFalse()
            ->and(Auth::attempt(['email' => $email, 'password' => $normalized]))->toBeFalse()
            ->and($storedHash($email))->toBe($hash)
            ->and(Auth::attempt(['email' => $email, 'password' => $raw]))->toBeTrue();

        $rehash = $storedHash($email);
        expect($rehash)->not->toBe($hash)
            ->and(Hash::info($rehash)['algoName'])->toBe('argon2id')
            ->and(password_verify($normalized, $rehash))->toBeTrue()
            ->and(Hash::needsRehash($rehash))->toBeFalse();
        Auth::logout();
        expect(Auth::attempt(['email' => $email, 'password' => $normalized]))->toBeTrue()
            ->and($storedHash($email))->toBe($rehash);
        Auth::logout();
    }
})->group('engines');

it('keeps legacy rehash evidence within the current application scope', function (): void {
    $raw = 'ｌantern-meadows-river';
    $hash = password_hash($raw, PASSWORD_ARGON2ID, Hash::info(Hash::make('lantern-meadows-river'))['options']);

    expect(Hash::needsRehash($hash))->toBeFalse()
        ->and(Hash::check($raw, $hash))->toBeTrue()
        ->and(Hash::needsRehash($hash))->toBeTrue();

    app()->forgetScopedInstances();

    expect(Hash::needsRehash($hash))->toBeFalse();
});

it('preserves legacy password bytes when there is no Unicode representation', function (): void {
    $raw = "lantern-meadows-\xFF";
    $hash = Hash::make($raw);

    expect(password_verify($raw, $hash))->toBeTrue()
        ->and(Hash::check($raw, $hash))->toBeTrue()
        ->and(Hash::needsRehash($hash))->toBeFalse();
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

it('refuses a legacy bcrypt match on 72 bytes or more or with a NUL byte, so only a complete secret migrates', function (string $stored, string $submitted): void {
    $legacy = password_hash($stored, PASSWORD_BCRYPT);
    DB::table('users')->insert(['email' => 'ada@example.test', 'password' => $legacy]);

    expect(password_verify($submitted, $legacy))->toBeTrue()
        ->and(Hash::check($submitted, $legacy))->toBeFalse()
        ->and(Auth::attempt(['email' => 'ada@example.test', 'password' => $submitted]))->toBeFalse()
        ->and(DB::table('users')->value('password'))->toBe($legacy);
})->with([
    'the original, 80 bytes' => [str_repeat('lantern-meadows-', 5), str_repeat('lantern-meadows-', 5)],
    'the original, 73 bytes' => [str_repeat('a', 73), str_repeat('a', 73)],
    'the original, exactly 72 bytes' => [str_repeat('a', 72), str_repeat('a', 72)],
    'the first 72 bytes of a longer original' => [str_repeat('lantern-meadows-', 5), substr(str_repeat('lantern-meadows-', 5), 0, 72)],
    'a typo after byte 72' => [str_repeat('lantern-meadows-', 5), str_repeat('lantern-meadows-', 4).'lantern-TYPO'],
    'a NUL byte' => ['lantern', "lantern\0meadows"],
]);

it('migrates a legacy bcrypt password of 71 bytes', function (): void {
    $password = str_repeat('a', 71);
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

it('writes hashes the hashed cast accepts, and hashes plaintext through the cast with Argon2id', function (): void {
    $model = new class extends Model
    {
        protected $table = 'users';

        protected $guarded = [];

        public $timestamps = false;

        protected function casts(): array
        {
            return ['password' => 'hashed'];
        }
    };

    $hash = app(PasswordPolicyService::class)->validatedHash('lantern-meadows');
    $model->newInstance(['email' => 'ada@example.test', 'password' => $hash])->save();
    $model->newInstance(['email' => 'bob@example.test', 'password' => 'lantern-meadows'])->save();
    $stored = DB::table('users')->pluck('password', 'email');

    expect($stored['ada@example.test'])->toBe($hash)
        ->and(Hash::info($stored['bob@example.test'])['algoName'])->toBe('argon2id')
        ->and(Hash::check('lantern-meadows', $stored['bob@example.test']))->toBeTrue()
        ->and(Hash::verifyConfiguration(app(Hasher::class)->make('lantern-meadows')))->toBeTrue();
});

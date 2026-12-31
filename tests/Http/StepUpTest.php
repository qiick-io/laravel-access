<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\SessionGuard;
use Illuminate\Cache\RateLimiter;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\Migrations\Migrator;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Encryption\Encrypter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpConfirmationData;
use Qiick\Access\Data\StepUpFactorRecoveryData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
use Qiick\Access\Data\StepUpSignInRecoveryReceiptData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Qiick\Access\Enums\StepUpRequirementEnum as Requirement;
use Qiick\Access\Http\Middleware\RequireStepUpMiddleware;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Laravel\StepUpServiceProvider;
use Qiick\Access\StepUp\StepUpProtectionService;
use Qiick\Access\StepUp\StepUpRateLimitService;
use Qiick\Access\StepUp\StepUpService;
use Qiick\Access\StepUp\StepUpSessionService;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;
use Qiick\Access\Testing\StepUpFixtureService;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\FakeStepUpProductService;

function stepUpProduct(): FakeStepUpProductService
{
    return app(FakeStepUpProductService::class);
}

function registerRecoveryBoundaryRoutes(): void
{
    Route::middleware('web')->post('test-recovery-boundary', static function (Request $request) {
        $result = app(StepUpService::class)->confirmFactorRecovery($request, 'context', $request->string('code')->toString());

        return response()->json($result->body, $result->status);
    });
    Route::middleware('web')->post('test-replacement-boundary', static function (Request $request) {
        return app(StepUpService::class)->consumeFactorRecovery($request, stepUpProduct()->action, static fn () => response()->noContent()) ?? response()->json([], 423);
    });
}

function stepUpAssertion(int $flags = 0x1D, string $id = 'key-id', ?string $handle = 'handle'): array
{
    return [
        'id' => $id,
        'rawId' => $id,
        'response' => [
            'userHandle' => $handle,
            'authenticatorData' => rtrim(strtr(base64_encode(str_repeat("\0", 32).chr($flags).str_repeat("\0", 4)), '+/', '-_'), '='),
        ],
    ];
}

test('step-up is off by default and adds no routes or bindings', function (): void {
    expect(config('access.step_up.enabled'))->toBeFalse()
        ->and(Route::has('access.step-up.begin'))->toBeFalse()
        ->and(Route::has('access.step-up.verify'))->toBeFalse()
        ->and(Route::has('access.step-up.callback'))->toBeFalse()
        ->and($this->app->bound(StepUpService::class))->toBeFalse();
});

test('step-up refuses to boot without its product integration', function (): void {
    config(['access.step_up.enabled' => true]);
    expect(fn () => $this->app->register(StepUpServiceProvider::class))->toThrow(RuntimeException::class, 'Step-up requires a product binding for '.StepUpProductContract::class.'.');
});

test('step-up accepts the configured browser guard and documented freshness bounds', function (int $timeout, int $skew): void {
    config(['access.step_up.enabled' => true, 'auth.password_timeout' => $timeout, 'access.step_up.oidc_clock_skew' => $skew, 'session.driver' => 'array']);
    $this->app->bind(StepUpProductContract::class, FakeStepUpProductService::class);
    $this->app->register(StepUpServiceProvider::class);
    expect($this->app->bound(StepUpService::class))->toBeTrue()
        ->and($this->app->bound(StepUpProtectionService::class))->toBeTrue();
})->with([[1, 0], [300, 60]]);

test('step-up refuses invalid session guard and freshness config at boot', function (string $key, mixed $value, string $message): void {
    config(['auth.password_timeout' => 300, 'session.driver' => 'array', $key => $value]);
    $this->app->bind(StepUpProductContract::class, FakeStepUpProductService::class);
    expect(fn () => $this->app->register(StepUpServiceProvider::class))->toThrow(RuntimeException::class, $message);
})->with([
    ['auth.guards.web.driver', 'token', 'first-party guard'],
    ['access.web_guards', [], 'first-party guard'],
    ['access.api_guards', ['web'], 'first-party guard'],
    ['session.driver', 'cookie', 'server-side sessions'],
    ['auth.password_timeout', '300', 'auth.password_timeout'],
    ['auth.password_timeout', 0, 'auth.password_timeout'],
    ['auth.password_timeout', 301, 'auth.password_timeout'],
    ['access.step_up.oidc_clock_skew', '30', 'oidc_clock_skew'],
    ['access.step_up.oidc_clock_skew', -1, 'oidc_clock_skew'],
    ['access.step_up.oidc_clock_skew', 61, 'oidc_clock_skew'],
]);

describe('step-up browser endpoints', function (): void {
    beforeEach(function (): void {
        config(['access.step_up.enabled' => true, 'auth.password_timeout' => 300, 'session.driver' => 'array', 'cache.default' => 'array']);
        $this->app->singleton(FakeStepUpProductService::class);
        $this->app->alias(FakeStepUpProductService::class, StepUpProductContract::class);
        (new AccessServiceProvider($this->app))->register();
        (require dirname(__DIR__, 2).'/database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php')->up();
        Schema::create('step_up_test_changes', static fn (Blueprint $table) => $table->increments('id'));

        Route::middleware(['web', RequireStepUpMiddleware::class])->get('test-security', static fn () => response()->noContent());
        Route::middleware('web')->post('test-mutation', static function (Request $request) {
            return app(StepUpProtectionService::class)->consume($request, $request->string('proof')->toString(), static function () {
                DB::table('step_up_test_changes')->insert(['id' => 1]);

                if (request()->boolean('fails')) {
                    throw new RuntimeException('Test mutation rolled back.');
                }

                return response()->noContent();
            });
        });
        Route::get('test-confirm', static fn () => response()->noContent())->name('password.confirm');
        Route::getRoutes()->refreshNameLookups();

        $user = new FakeAuthenticatable;
        $this->actingAs($user, 'web');
        $guard = Auth::guard('web');
        expect($guard)->toBeInstanceOf(SessionGuard::class);
        $this->withSession([$guard->getName() => $user->getAuthIdentifier()]);
        $this->withCookie(session()->getName(), session()->getId())->withCredentials();
    });

    afterEach(function (): void {
        Schema::dropIfExists('step_up_test_changes');
        Schema::dropIfExists('access_step_up_states');
    });

    test('step-up fixtures share the live authenticator budget and keep accounts and factors separate', function (): void {
        $fixtures = app(StepUpFixtureService::class);
        $fixtures->seedAuthenticatorFailures('1', Method::Password, 99);
        $fixtures->seedAuthenticatorFailures('1', Method::Totp, 17);
        $fixtures->seedAuthenticatorFailures('2', Method::Password, 3);

        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'incorrect'])->assertUnprocessable();
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertTooManyRequests();
        expect($fixtures->authenticatorFailures('1', Method::Password))->toBe(100)
            ->and($fixtures->authenticatorFailures('1', Method::Totp))->toBe(17)
            ->and($fixtures->authenticatorFailures('2', Method::Password))->toBe(3);

        app(StepUpService::class)->resetAuthenticator('1', Method::Password);
        expect($fixtures->authenticatorFailures('1', Method::Password))->toBeNull()
            ->and($fixtures->authenticatorFailures('1', Method::Totp))->toBe(17);
    });

    test('step-up fixtures lock and roll back with the account transaction', function (): void {
        $fixtures = app(StepUpFixtureService::class);
        $fixtures->seedAuthenticatorFailures('1', Method::Passkey, 100, 'other-key');
        $lockLevels = [];
        DB::listen(static function (QueryExecuted $query) use (&$lockLevels): void {
            if (str_starts_with(strtolower($query->sql), 'insert') && str_contains($query->sql, StepUpStoreService::TABLE)) {
                $lockLevels[] = $query->connection->transactionLevel();
            }
        });

        $connection = DB::connection();
        $connection->beginTransaction();

        try {
            $fixtures->seedAuthenticatorFailures('1', Method::Passkey, 99, 'first-key');
            expect($fixtures->authenticatorFailures('1', Method::Passkey, 'first-key'))->toBe(99)
                ->and($fixtures->authenticatorFailures('1', Method::Passkey, 'other-key'))->toBe(100)
                ->and($lockLevels)->toBe([2]);
        } finally {
            $connection->rollBack();
        }

        expect($fixtures->authenticatorFailures('1', Method::Passkey, 'first-key'))->toBeNull()
            ->and($fixtures->authenticatorFailures('1', Method::Passkey, 'other-key'))->toBe(100)
            ->and($fixtures->authenticatorFailures('1', Method::Passkey))->toBeNull();
    });

    test('step-up fixtures refuse negative counts and use outside the test environment', function (): void {
        $fixtures = app(StepUpFixtureService::class);
        expect(fn () => $fixtures->seedAuthenticatorFailures('1', Method::Password, -1))
            ->toThrow(LogicException::class, 'cannot be negative');
        $fixtures->seedAuthenticatorFailures('1', Method::Password, 0);
        expect($fixtures->authenticatorFailures('1', Method::Password))->toBe(0);

        $this->app['env'] = 'production';

        try {
            expect(fn () => app(StepUpFixtureService::class))->toThrow(LogicException::class, 'is test-only')
                ->and(fn () => $fixtures->seedAuthenticatorFailures('1', Method::Password, 100))->toThrow(LogicException::class, 'is test-only');
        } finally {
            $this->app['env'] = 'testing';
        }

        expect($fixtures->authenticatorFailures('1', Method::Password))->toBe(0);
    });

    test('step-up fixtures reject the combined password and TOTP method for failure counters', function (Closure $operation): void {
        $fixtures = app(StepUpFixtureService::class);

        expect(fn () => $operation($fixtures))->toThrow(LogicException::class, 'Use Password or Totp for their separate failure counters.');
    })->with([
        'seed' => [static fn (StepUpFixtureService $fixtures) => $fixtures->seedAuthenticatorFailures('1', Method::PasswordAndTotp, 100)],
        'read' => [static fn (StepUpFixtureService $fixtures) => $fixtures->authenticatorFailures('1', Method::PasswordAndTotp)],
    ]);

    test('step-up confirmation fixtures keep browser sessions separate and respect termination and expiry', function (): void {
        $this->freezeTime();
        $fixtures = app(StepUpFixtureService::class);
        $product = stepUpProduct();
        $sessionId = session()->getId();
        $otherSession = 'other-browser-session';
        $action = $product->action;
        $factors = $product->factors;

        expect($fixtures->seedConfirmation('1', $sessionId, $action, $factors))->toBeNull()
            ->and($fixtures->hasRecentConfirmation('1', $sessionId))->toBeTrue()
            ->and($fixtures->hasRecentConfirmation('1', $otherSession))->toBeFalse()
            ->and($fixtures->hasRecentConfirmation('2', $sessionId))->toBeFalse()
            ->and($fixtures->isSessionTerminated('1', $sessionId))->toBeFalse();
        $this->get('/test-security')->assertNoContent();
        $fixtures->seedConfirmation('1', $otherSession, $action, $factors);

        app(StepUpService::class)->invalidateSession('1', $sessionId);
        expect($fixtures->hasRecentConfirmation('1', $sessionId))->toBeFalse()
            ->and($fixtures->hasRecentConfirmation('1', $otherSession))->toBeTrue()
            ->and($fixtures->isSessionTerminated('1', $sessionId))->toBeTrue()
            ->and($fixtures->isSessionTerminated('1', $otherSession))->toBeFalse()
            ->and(fn () => $fixtures->seedConfirmation('1', $sessionId, $action, $factors))
            ->toThrow(LogicException::class, 'terminated session');

        $this->travel(StepUpService::FRESHNESS)->seconds();
        expect($fixtures->hasRecentConfirmation('1', $otherSession))->toBeFalse()
            ->and($fixtures->isSessionTerminated('1', $sessionId))->toBeFalse();
    });

    test('step-up confirmation fixtures issue a single-use proof for the exact action', function (): void {
        $fixtures = app(StepUpFixtureService::class);
        $product = stepUpProduct();
        $action = new StepUpActionData('personal-data', 'draft:1', Requirement::Recent, requiresSingleUse: true);
        $product->action = $action;
        $proof = $fixtures->seedConfirmation('1', session()->getId(), $action, $product->factors);

        expect($proof)->toBeString()->toHaveLength(64)
            ->and($fixtures->hasRecentConfirmation('1', session()->getId()))->toBeFalse();

        $product->action = new StepUpActionData('personal-data', 'draft:2', Requirement::Recent, requiresSingleUse: true);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $product->action = $action;
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
    });

    test('step-up confirmation fixtures need an eligible local factor', function (StepUpFactorsData $factors): void {
        expect(fn () => app(StepUpFixtureService::class)->seedConfirmation('1', session()->getId(), stepUpProduct()->action, $factors))
            ->toThrow(LogicException::class, 'requires an eligible local method');
    })->with([
        'no factors' => [new StepUpFactorsData('initial', hasPassword: false)],
        'identity provider only' => [new StepUpFactorsData('initial', hasPassword: false, issuer: 'https://idp.example.test', subject: 'linked')],
    ]);

    test('step-up confirmation fixtures store a proof only up to the action freshness limit', function (int $actionFreshness, int $storedFreshness): void {
        $this->freezeTime();
        $product = stepUpProduct();
        $sessionId = session()->getId();
        $action = new StepUpActionData('personal-data', 'draft:1', Requirement::Recent, requiresSingleUse: true, freshness: $actionFreshness);
        $proof = app(StepUpFixtureService::class)->seedConfirmation('1', $sessionId, $action, $product->factors);
        $key = StepUpSessionService::prefix($sessionId).'proof:'.hash('sha256', $proof);
        $read = static fn (): mixed => app(StepUpStoreService::class)->read('1', static fn (StepUpStateService $state): mixed => $state->get($key));

        $this->travel($storedFreshness - 1)->seconds();
        expect($read())->toBeInstanceOf(StepUpConfirmationData::class);
        $this->travel(1)->seconds();
        expect($read())->toBeNull();
    })->with([
        'shorter action window' => [30, 30],
        'package freshness ceiling' => [600, StepUpService::FRESHNESS],
    ]);

    test('factor recovery opts in via product policy and issues one live proof for the replacement', function (): void {
        $this->freezeTime();
        Route::middleware('web')->post('test-recovery', static function (Request $request) {
            $result = app(StepUpService::class)->confirmFactorRecovery($request, 'context', $request->string('code')->toString());

            return response()->json($result->body, $result->status);
        });
        Route::middleware('web')->post('test-replacement', static function (Request $request) {
            return app(StepUpService::class)->consumeFactorRecovery($request, stepUpProduct()->action, static function (StepUpConfirmationData $proof) use ($request) {
                expect($proof->method)->toBe(Method::RecoveryCode);
                DB::table('step_up_test_changes')->insert(['id' => 1]);

                if ($request->boolean('fails')) {
                    throw new RuntimeException('Factor replacement failed.');
                }

                return response()->noContent();
            }) ?? response()->json([], 423);
        });
        $code = ['code' => 'test-recovery-code'];
        $this->postJson('/test-recovery', $code)->assertForbidden();
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $this->postJson('/test-recovery', ['code' => 'incorrect'])->assertUnprocessable();
        $proof = $this->postJson('/test-recovery', $code)->assertOk()
            ->assertJsonPath('method', Method::RecoveryCode->value)
            ->assertJsonPath('expires_at', now()->getTimestamp() + StepUpService::FRESHNESS)->json('proof');
        expect($proof)->toMatch('/^factor-recovery-[a-f0-9]{64}$/');
        $this->postJson('/test-recovery', $code)->assertUnprocessable();

        $headers = ['X-Step-Up-Proof' => $proof];
        $action = stepUpProduct()->action;
        stepUpProduct()->action = new StepUpActionData($action->purpose, 'different target', $action->requirement);
        $this->postJson('/test-replacement', [], $headers)->assertStatus(423);
        stepUpProduct()->action = $action;
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true, isPreflight: true);
        $this->postJson('/test-replacement', [], $headers)->assertNoContent();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);

        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $this->postJson('/test-replacement', ['fails' => true], $headers)->assertServerError();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
        $this->postJson('/test-replacement', [], $headers)->assertNoContent();
        $this->postJson('/test-replacement', [], $headers)->assertStatus(423);
        expect(DB::table('step_up_test_changes')->count())->toBe(1);
        expect(stepUpProduct()->audit)->toContain(
            ['recovery.invalid_code', Method::RecoveryCode, null, null],
            ['recovery.verified', Method::RecoveryCode, null, null],
            ['recovery.factor_action', Method::RecoveryCode, null, null],
        );
    });

    test('wrong factor recovery codes count toward the session failure limit', function (): void {
        $this->freezeTime();
        Route::middleware('web')->post('test-recovery', static function (Request $request) {
            $result = app(StepUpService::class)->confirmFactorRecovery($request, 'context', $request->string('code')->toString());

            return response()->json($result->body, $result->status);
        });
        $fixture = stepUpProduct();
        $fixture->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $sessionId = session()->getId();

        foreach (range(1, 4) as $ignored) {
            $this->postJson('/test-recovery', ['code' => 'incorrect'])->assertUnprocessable()->assertExactJson([]);
        }

        $this->postJson('/test-recovery', ['code' => 'incorrect'])->assertStatus(401)->assertExactJson(['code' => 'step_up_session_terminated']);
        $prefix = StepUpSessionService::prefix($sessionId);
        expect($fixture->notifications)->toBe(1)
            ->and($fixture->audit)->toContain(['recovery.invalid_code', Method::RecoveryCode, null, null], ['verify.session_terminated', Method::RecoveryCode, null, null])
            ->and(app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): ?bool => $state->get($prefix.'terminated')))->toBeTrue()
            ->and($fixture->hasRecoveryCode)->toBeTrue();
        $this->assertGuest('web');
    });

    test('factor recovery counts wrong codes toward the recovery-code authenticator ceiling', function (): void {
        Route::middleware('web')->post('test-recovery', static function (Request $request) {
            $result = app(StepUpService::class)->confirmFactorRecovery($request, 'context', $request->string('code')->toString());

            return response()->json($result->body, $result->status);
        });
        $fixture = stepUpProduct();
        $fixture->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $fixtures = app(StepUpFixtureService::class);

        $this->postJson('/test-recovery', ['code' => 'incorrect'])->assertUnprocessable()->assertExactJson([]);
        expect($fixtures->authenticatorFailures('1', Method::RecoveryCode))->toBe(1);

        $this->postJson('/test-recovery', ['code' => 'test-recovery-code'])->assertOk();
        expect($fixtures->authenticatorFailures('1', Method::RecoveryCode))->toBeNull();

        $fixture->hasRecoveryCode = true;
        $fixtures->seedAuthenticatorFailures('1', Method::RecoveryCode, 100);
        $this->postJson('/test-recovery', ['code' => 'test-recovery-code'])->assertStatus(429)
            ->assertExactJson(['code' => 'step_up_verify_authenticator_locked']);
        expect($fixture->hasRecoveryCode)->toBeTrue()
            ->and($fixture->audit)->toContain(['verify.authenticator_locked', Method::RecoveryCode, null, null]);

        $fixtures->seedAuthenticatorFailures('1', Method::RecoveryCode, 99);
        $this->postJson('/test-recovery', ['code' => 'test-recovery-code'])->assertOk()->assertJsonStructure(['proof']);
    });

    test('continues a sign-in factor recovery only for the opted-in replacement and credential version', function (): void {
        $this->freezeTime();
        Route::middleware('web')->post('test-replacement', static function (Request $request) {
            return app(StepUpService::class)->consumeFactorRecovery($request, stepUpProduct()->action, static function () {
                if (stepUpProduct()->action->purpose === 'remove-factor') {
                    stepUpProduct()->factors = new StepUpFactorsData('replacement', hasPassword: true);
                }

                return response()->noContent();
            }) ?? response()->json([], 423);
        });
        $product = stepUpProduct();
        $product->action = new StepUpActionData('remove-factor', 'current-key', Requirement::ReplacePasskey, freshness: 20);
        $receipt = new StepUpSignInRecoveryReceiptData('trusted-sign-in', 1, $product->factors->credentialVersion, now()->getTimestamp());
        $product->recovery = new StepUpFactorRecoveryData(canConfirm: true, replacementPurpose: 'enroll-factor', receipt: $receipt);
        $this->postJson('/test-replacement')->assertNoContent();
        $this->travel(21)->seconds();
        expect(app(StepUpStoreService::class)->read('1', fn (StepUpStateService $state) => $state->get('factor-recovery-used:'.hash('sha256', $receipt->id))))->toBeTrue();
        $product->action = new StepUpActionData('remove-factor', 'current-key', Requirement::ReplacePasskey);
        $product->factors = new StepUpFactorsData($receipt->credentialVersion, hasPassword: true);
        $this->postJson('/test-replacement')->assertStatus(423);
        $product->factors = new StepUpFactorsData('replacement', hasPassword: true);

        $product->recovery = new StepUpFactorRecoveryData(canConfirm: false);
        $product->action = new StepUpActionData('other-factor', 'new-key', Requirement::ReplacePasskey);
        $this->postJson('/test-replacement')->assertStatus(423);
        $product->action = new StepUpActionData('enroll-factor', 'new-key', Requirement::ReplacePasskey);
        $product->factors = new StepUpFactorsData('wrong-version', hasPassword: true);
        $this->postJson('/test-replacement')->assertStatus(423);
        $product->factors = new StepUpFactorsData('replacement', hasPassword: true);
        $this->postJson('/test-replacement')->assertNoContent();
        $this->postJson('/test-replacement')->assertStatus(423);
    });

    test('recovery verification uses its ten-attempt throttle and leaves the code unspent', function (): void {
        registerRecoveryBoundaryRoutes();
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        stepUpProduct()->deniesAction = true;
        $this->postJson('/test-recovery-boundary', ['code' => 'test-recovery-code'])->assertForbidden();
        stepUpProduct()->deniesAction = false;

        // The account throttle spans sessions; each session ends at its fifth wrong code.
        foreach (range(1, 9) as $attempt) {
            if ($attempt % 4 === 1) {
                $prefix = StepUpSessionService::prefix(session()->getId());
                app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state) => $state->forgetSession($prefix));
            }

            $this->postJson('/test-recovery-boundary', ['code' => 'incorrect'])->assertUnprocessable();
        }

        $this->postJson('/test-recovery-boundary', ['code' => 'test-recovery-code'])->assertTooManyRequests();
        expect(stepUpProduct()->hasRecoveryCode)->toBeTrue();
    });

    test('terminating one browser refuses recovery confirmation and consumption in that browser', function (): void {
        registerRecoveryBoundaryRoutes();
        Route::middleware('web')->post('test-revoke-recovery-session', static function (Request $request) {
            app(StepUpService::class)->invalidateSession('1', $request->session()->getId());

            return response()->noContent();
        });
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $this->postJson('/test-revoke-recovery-session')->assertNoContent();
        $this->postJson('/test-recovery-boundary', ['code' => 'test-recovery-code'])->assertForbidden();
        $this->postJson('/test-replacement-boundary')->assertForbidden();
        expect(stepUpProduct()->hasRecoveryCode)->toBeTrue();
    });

    test('recovery proofs expire at the action freshness boundary even during preflight', function (int $freshness): void {
        $this->freezeTime();
        registerRecoveryBoundaryRoutes();
        stepUpProduct()->action = new StepUpActionData('enroll-factor', 'lost-key', Requirement::ReplacePasskey, freshness: $freshness);
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true);
        $proof = $this->postJson('/test-recovery-boundary', ['code' => 'test-recovery-code'])->assertOk()->json('proof');
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(canConfirm: true, isPreflight: true);
        $headers = ['X-Step-Up-Proof' => $proof];
        $boundary = min($freshness, StepUpService::FRESHNESS);

        $this->travel($boundary - 1)->seconds();
        $this->postJson('/test-replacement-boundary', [], $headers)->assertNoContent()->assertHeader('Cache-Control', 'no-store, private');
        $this->travel(1)->second();
        $this->postJson('/test-replacement-boundary', [], $headers)->assertStatus(423);
    })->with([30, 600]);

    test('recovery sign-in receipts require live eligibility, the same browser account and a valid timestamp', function (bool $canConfirm, int $userId, int $clockOffset): void {
        $this->freezeTime();
        registerRecoveryBoundaryRoutes();
        $version = stepUpProduct()->factors->credentialVersion;
        stepUpProduct()->recovery = new StepUpFactorRecoveryData(
            canConfirm: $canConfirm, receipt: new StepUpSignInRecoveryReceiptData('receipt', $userId, $version, now()->getTimestamp() + $clockOffset),
        );
        $this->postJson('/test-replacement-boundary')->assertStatus(423);
    })->with([[true, 2, 0], [true, 1, 1], [false, 1, 0]]);

    test('an adapter implementing only the original step-up contract does not opt in to recovery', function (): void {
        registerRecoveryBoundaryRoutes();
        $this->app->bind(StepUpProductContract::class, static fn () => Mockery::mock(StepUpProductContract::class));

        $this->postJson('/test-recovery-boundary', ['code' => 'test-recovery-code'])->assertForbidden();
        $this->postJson('/test-replacement-boundary')->assertStatus(423);
    });

    test('recovery requires the live route intent and a successful change before carrying assurance forward', function (): void {
        $product = stepUpProduct();
        $original = new StepUpActionData('remove-factor', 'current-key', Requirement::ReplacePasskey);
        $product->action = $original;
        $product->recovery = new StepUpFactorRecoveryData(canConfirm: true, replacementPurpose: 'enroll-factor', receipt: new StepUpSignInRecoveryReceiptData(
            'one-sign-in', 1, $product->factors->credentialVersion, now()->getTimestamp(),
        ));
        registerRecoveryBoundaryRoutes();
        Route::middleware('web')->post('test-replacement-with-intent', static function (Request $request) use ($original) {
            return app(StepUpService::class)->consumeFactorRecovery($request, $original, static function () {
                stepUpProduct()->factors = new StepUpFactorsData('replacement', hasPassword: true);

                return response()->json([], 409);
            }) ?? response()->json([], 423);
        });

        $product->action = new StepUpActionData('remove-factor', 'different-key', Requirement::ReplacePasskey);
        $this->postJson('/test-replacement-with-intent')->assertStatus(423);
        $product->action = $original;
        $this->postJson('/test-replacement-with-intent')->assertConflict();
        $product->action = new StepUpActionData('enroll-factor', 'new-key', Requirement::ReplacePasskey);
        $product->recovery = new StepUpFactorRecoveryData(canConfirm: false);
        $this->postJson('/test-replacement-boundary')->assertStatus(423);
    });

    test('locks step-up account state during caller-owned browser session revocation', function (): void {
        $writes = [];
        DB::listen(static function (QueryExecuted $query) use (&$writes): void {
            if (str_starts_with(strtolower($query->sql), 'insert') && str_contains($query->sql, StepUpStoreService::TABLE)) {
                $writes[] = $query->connection->transactionLevel();
            }
        });

        expect(fn () => app(StepUpService::class)->lockAccountState('17'))->toThrow(LogicException::class, 'requires an open transaction')
            ->and($writes)->toBe([]);

        DB::transaction(static function () use (&$writes): void {
            app(StepUpService::class)->lockAccountState('17');

            expect($writes)->toBe([2])->and(DB::transactionLevel())->toBe(1);
        });
    });

    test('step-up registers its own migration and schedules one daily prune', function (): void {
        expect(array_map(realpath(...), app(Migrator::class)->paths()))->toContain(realpath(dirname(__DIR__, 2).'/database/migrations/step-up'));
        $event = collect(app(Schedule::class)->events())->first(static fn ($event): bool => str_contains((string) $event->command, 'access:prune-step-up'));
        expect($event)->not->toBeNull()
            ->and($event->expression)->toBe('0 0 * * *')
            ->and($event->onOneServer)->toBeTrue()
            ->and($event->withoutOverlapping)->toBeTrue();
    });

    test('password checks ignore a legacy stamp, preserve redirects, and expire at 300 seconds', function (): void {
        $this->freezeTime();
        $this->withSession(['auth.password_confirmed_at' => now()->getTimestamp()]);
        $this->get('/test-security')->assertRedirect(route('password.confirm'))->assertSessionHas('url.intended', '/test-security');
        $this->getJson('/test-security')->assertStatus(423)->assertExactJson(['message' => 'Password confirmation required.']);
        $this->postJson('/user/step-up/begin')->assertOk()->assertJsonPath('methods', ['password']);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->travel(121)->seconds();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])
            ->assertOk()->assertJsonPath('method', 'password')->assertJsonMissingPath('proof')
            ->assertHeader('Cache-Control', 'no-store, private')->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertSessionHas('auth.password_confirmed_at', now()->getTimestamp());
        $this->travel(299)->seconds();
        $this->getJson('/test-security')->assertNoContent();
        $this->travel(1)->seconds();
        $this->getJson('/test-security')->assertStatus(423);
    });

    test('an API credential or impersonation disqualifies a live browser session', function (): void {
        $this->postJson('/user/step-up/begin', [], ['Authorization' => 'Bearer test-token'])->assertForbidden();
        $this->postJson('/user/step-up/verify', [], ['X-Api-Key' => 'test-key'])->assertForbidden();
        AccessContext::enter(new ActorContextData(ActorKindEnum::OAuthGrant, new FakeAuthenticatable));
        $this->postJson('/user/step-up/begin')->assertForbidden();
        stepUpProduct()->isImpersonated = true;
        $this->postJson('/user/step-up/begin')->assertForbidden();
        $this->postJson('/user/step-up/verify')->assertForbidden();
        $this->get('/user/step-up/callback')->assertForbidden();
        $this->getJson('/test-security')->assertForbidden();
        expect(stepUpProduct()->audit)->toContain(['begin.caller_denied', null, null, null], ['verify.caller_denied', null, null, null], ['protected.caller_denied', null, null, null]);
    });

    test('local credential fields are accepted only from the POST body', function (): void {
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify?password=test-password', ['attempt' => $attempt])->assertUnprocessable();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->post('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk()->assertJsonPath('method', 'password');
    });

    test('a local password-only action proof matches the typed name and rolls back with the mutation', function (string $purpose): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData($purpose, 'user:1', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $body = ['method' => 'password', 'context' => 'context'];
        $attempt = $this->postJson('/user/step-up/begin', $body)->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Wrong'])->assertUnprocessable();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Example'])->assertUnprocessable();
        $attempt = $this->postJson('/user/step-up/begin', $body)->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Example'])
            ->assertOk()->assertSessionMissing('auth.password_confirmed_at')->json('proof');
        expect($proof)->toMatch('/\A[0-9a-f]{64}\z/');

        $fixture->action = new StepUpActionData($purpose, 'user:2', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $fixture->action = new StepUpActionData($purpose, 'user:1', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $this->postJson('/test-mutation', ['proof' => $proof, 'fails' => true])->assertServerError();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
    })->with(['change-email', 'delete-account']);

    test('an enrolled factor rejects weak methods and invalidates a prior password proof', function (): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('email', 'draft-fingerprint', Requirement::StrongOrPasswordOnly);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk()->json('proof');
        $fixture->factors = new StepUpFactorsData('enrolled', hasPassword: true, hasTotp: true, passkeyIds: ['key-id'], totpGeneration: 'totp-1');
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $this->postJson('/user/step-up/begin')->assertOk()->assertJsonPath('methods', ['passkey', 'password_and_totp']);
        $this->postJson('/user/step-up/begin', ['can_use_passkey' => false])->assertOk()->assertJsonPath('methods', ['password_and_totp']);
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertForbidden();
        $this->postJson('/user/step-up/begin', ['method' => 'totp'])->assertForbidden();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password_and_totp'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'code' => '123456'])->assertOk()->assertJsonPath('method', 'password_and_totp');
        expect(app(StepUpService::class)->verifySignInTotp(Request::create('/login'), new FakeAuthenticatable, '123456'))->toBeFalse();
    });

    test('a reused sign-in code is refused at step-up across changes to another factor', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: true, hasTotp: true, totpGeneration: 'totp-1');
        expect(app(StepUpService::class)->verifySignInTotp(Request::create('/login'), new FakeAuthenticatable, '123456'))->toBeTrue();
        $fixture->factors = new StepUpFactorsData('new-passkey', hasPassword: true, hasTotp: true, passkeyIds: ['key-id'], totpGeneration: 'totp-1');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'totp'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => '123456'])->assertUnprocessable();
    });

    test('the passkey challenge restricts eligible credentials, requires UV and audits verified backup flags', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, passkeyIds: ['key-id'], webauthnHandle: 'handle');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()
            ->assertJsonPath('public_key.userVerification', 'required')
            ->assertJsonPath('public_key.allowCredentials', [['type' => 'public-key', 'id' => 'key-id']])
            ->assertJsonPath('expires_in', 120)->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion(0x0D)])
            ->assertOk()->assertJsonPath('method', 'passkey');
        expect($fixture->audit)->toContain(['verify.succeeded', Method::Passkey, true, false]);
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion()])->assertUnprocessable();
    });

    test('passes only verified assertions with matching ownership, handle, UV and challenge lifetime', function (int $flags, string $id, ?string $handle, bool $isVendorValid, int $seconds): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, passkeyIds: ['key-id'], webauthnHandle: 'handle');
        $fixture->isPasskeyValid = $isVendorValid;
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()->json('attempt');
        $this->travel($seconds)->seconds();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion($flags, $id, $handle)])->assertUnprocessable();
    })->with([
        'no user verification' => [0x19, 'key-id', null, true, 0],
        'no user presence' => [0x1C, 'key-id', null, true, 0],
        'wrong owner' => [0x1D, 'other-key', null, true, 0],
        'wrong handle' => [0x1D, 'key-id', 'another-handle', true, 0],
        'signature, origin or RP binding rejected by Passkeys' => [0x1D, 'key-id', 'handle', false, 0],
        'expired challenge' => [0x1D, 'key-id', null, true, 120],
    ]);

    test('a fresh same-identity OIDC callback completes the attempt only once', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, issuer: 'https://idp.example.test', subject: 'linked');
        $this->postJson('/user/step-up/begin')->assertOk()->assertJsonPath('methods', ['identity_provider']);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        expect($fixture->oidcParameters)->toMatchArray(['prompt' => 'login', 'max_age' => 0, 'state' => $attempt, 'code_challenge_method' => 'S256']);
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp() - 10);
        $callback = '/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']);
        $this->get($callback)->assertRedirect('/security')->assertHeader('Referrer-Policy', 'no-referrer');
        $this->travel(290)->seconds();
        $this->getJson('/test-security')->assertStatus(423);
        $this->get($callback)->assertUnprocessable();
    });

    test('an OIDC callback must be recent and match the linked identity and assurance', function (int $age, string $subject, string $issuer, bool $isAssured): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, issuer: 'https://idp.example.test', subject: 'linked');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData($issuer, $subject, $fixture->oidcParameters['nonce'], now()->getTimestamp() - $age);
        $fixture->acceptsAssurance = $isAssured;
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))->assertUnprocessable();
        $this->getJson('/test-security')->assertStatus(423);
    })->with([
        'stale authentication' => [31, 'linked', 'https://idp.example.test', true],
        'future authentication' => [-31, 'linked', 'https://idp.example.test', true],
        'wrong subject' => [0, 'different', 'https://idp.example.test', true],
        'wrong issuer' => [0, 'linked', 'https://other.example.test', true],
        'insufficient assurance' => [0, 'linked', 'https://idp.example.test', false],
    ]);

    test('an IdP proof requires typed intent before redirecting and only resumes a local page', function (): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('email', 'draft', Requirement::Strong, typedName: 'Example', continuation: 'https://other.example.test/');
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, issuer: 'https://idp.example.test', subject: 'linked');
        $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertUnprocessable();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider', 'typed_name' => 'Example'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp(), amr: ['mfa']);
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))
            ->assertRedirect('/')->assertHeader('Cache-Control', 'no-store, private')->assertSessionHas(StepUpService::CALLBACK_PROOF);
    });

    test('a linked account can begin local password confirmation without starting OIDC', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', true, issuer: 'https://idp.example.test', subject: 'linked');
        Route::middleware('web')->post('test-step-up-response', static function (Request $request) {
            $response = app(StepUpService::class)->begin($request);
            expect($response->body['methods'])->toBe(['password', 'identity_provider']);

            return response()->json($response->body, $response->status);
        });

        $this->postJson('/test-step-up-response', ['method' => 'password'])
            ->assertOk()->assertJsonMissingPath('redirect')->assertJsonStructure(['attempt']);
        expect($fixture->oidcParameters)->toBe([]);
    });

    test('step-up can resume at the local root when no continuation was configured', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $fixture->action = new StepUpActionData('security', 'read', Requirement::Recent);
        $state = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp());
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $state, 'code' => 'example-code']))->assertRedirect('/');
    });

    test('actions can require a dedicated proof even when a recent method is eligible', function (): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('personal-data', 'draft:1', Requirement::Recent, requiresSingleUse: true);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk()->assertJsonStructure(['proof']);
    });

    test('an exhausted authenticator stays blocked until full authentication with it', function (): void {
        app(StepUpStoreService::class)->write('1', static function (StepUpStateService $state): void {
            $state->put('factor:password', 99);
        });
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'incorrect'])->assertUnprocessable();
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertTooManyRequests();
        app(StepUpService::class)->resetAuthenticator('1', Method::Totp);
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertTooManyRequests();
        app(StepUpService::class)->resetAuthenticator('1', Method::Password);
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk();
    });

    test('a locked passkey is omitted while another enrolled passkey remains available', function (): void {
        stepUpProduct()->factors = new StepUpFactorsData('initial', hasPassword: false, passkeyIds: ['key-id', 'another-key']);
        app(StepUpStoreService::class)->write('1', static function (StepUpStateService $state): void {
            $state->put('factor:passkey:'.hash('sha256', 'key-id'), 100);
        });
        $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()
            ->assertJsonPath('public_key.allowCredentials', [['type' => 'public-key', 'id' => 'another-key']]);
        app(StepUpService::class)->resetAuthenticator('1', Method::Passkey, 'key-id');
        $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()
            ->assertJsonPath('public_key.allowCredentials', [['type' => 'public-key', 'id' => 'key-id'], ['type' => 'public-key', 'id' => 'another-key']]);
    });

    test('independent HTTP rate limits do not count as verification failures', function (): void {
        $this->freezeTime();

        foreach (range(1, 15) as $request) {
            $this->postJson('/user/step-up/begin')->assertOk();
        }
        $this->postJson('/user/step-up/begin')->assertTooManyRequests();
        $this->postJson('/user/step-up/verify')->assertUnprocessable();
        expect(stepUpProduct()->audit)->toContain(['begin.throttled', null, null, null]);
    });

    test('a request without a live attempt never locks the state row', function (string $case): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', true, issuer: 'https://idp.example.test', subject: 'linked');
        $local = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $provider = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');

        if ($case === 'terminated session') {
            app(StepUpService::class)->invalidateSession('1', session()->getId());
        }
        $statements = [];
        DB::connection()->beforeExecuting(static function (string $sql) use (&$statements): void {
            $statements[] = strtolower($sql);
        });
        $response = match ($case) {
            'unknown callback' => $this->getJson('/user/step-up/callback?state='.str_repeat('f', 64)),
            'local attempt on the callback' => $this->getJson('/user/step-up/callback?state='.$local),
            'unknown submission' => $this->postJson('/user/step-up/verify', ['attempt' => str_repeat('f', 64)]),
            'provider attempt submitted' => $this->postJson('/user/step-up/verify', ['attempt' => $provider]),
            'terminated session' => $this->getJson('/user/step-up/callback?state='.$provider),
        };
        $response->assertStatus($case === 'terminated session' ? 403 : 422);
        $touching = array_values(array_filter($statements, static fn (string $sql): bool => str_contains($sql, StepUpStoreService::TABLE)));
        expect($touching)->toHaveCount(1)
            ->and($touching[0])->toStartWith('select')->not->toContain('for update');

        if ($case !== 'terminated session') {
            $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp());
            $this->get('/user/step-up/callback?'.http_build_query(['state' => $provider, 'code' => 'example-code']))->assertRedirect('/security');
        }
    })->with(['unknown callback', 'local attempt on the callback', 'unknown submission', 'provider attempt submitted', 'terminated session']);

    test('an attempt claimed between the unlocked look and the lock cannot verify', function (): void {
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $key = StepUpSessionService::prefix(session()->getId()).'attempt:'.hash('sha256', $attempt);
        $hasClaimed = false;
        DB::listen(static function (QueryExecuted $query) use ($key, &$hasClaimed): void {
            if (! $hasClaimed && str_contains($query->sql, StepUpStoreService::TABLE)) {
                $hasClaimed = true;
                app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): mixed => $state->take($key));
            }
        });

        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])
            ->assertUnprocessable()->assertExactJson(['code' => 'step_up_verification_failed']);
        expect($hasClaimed)->toBeTrue()
            ->and(stepUpProduct()->audit)->not->toContain(['verify.succeeded', Method::Password, null, null]);
    });

    test('refused step-up requests write nothing on the database cache', function (string $saturated): void {
        $this->freezeTime();
        Schema::create('cache', static function (Blueprint $table): void {
            $table->string('key')->primary();
            $table->mediumText('value');
            $table->integer('expiration');
        });

        try {
            config(['cache.default' => 'database', 'cache.stores.database' => ['driver' => 'database', 'table' => 'cache', 'connection' => null]]);
            app()->forgetInstance(RateLimiter::class);
            app()->instance(RateLimiter::class, new RateLimiter(Cache::store('database')));
            $submit = fn () => $this->postJson('/user/step-up/verify', ['attempt' => str_repeat('f', 64)]);
            $return = fn () => $this->getJson('/user/step-up/callback?state='.str_repeat('f', 64));

            foreach (range(1, 60) as $request) {
                $submit()->assertUnprocessable();
            }

            if ($saturated === 'account') {
                foreach (range(1, 5) as $request) {
                    $return()->assertUnprocessable();
                }
            } else {
                // Other callers behind the same gateway spend its budget. The account keeps its own.
                $gateway = Request::create('/user/step-up/callback', server: ['REMOTE_ADDR' => '127.0.0.1']);

                foreach (range(1, 100) as $request) {
                    expect(app(StepUpRateLimitService::class)->allowsUnboundCallbackAudit($gateway, null))->toBeTrue();
                }
            }
            $attempts = app(RateLimiter::class)->attempts('access:step-up:unbound-callback:account:'.StepUpStoreService::accountKey('1'));
            expect((int) $attempts)->toBe($saturated === 'account' ? 5 : 0)
                ->and(DB::table('cache')->count())->toBeGreaterThan(0);
            $statements = [];
            DB::connection()->beforeExecuting(static function (string $sql) use (&$statements): void {
                $statements[] = strtolower($sql);
            });
            $submit()->assertTooManyRequests()->assertExactJson(['code' => 'step_up_verify_throttled']);
            $return()->assertUnprocessable();
            expect($statements)->not->toBe([])
                ->and(array_filter($statements, static fn (string $sql): bool => ! str_starts_with($sql, 'select') || str_contains($sql, 'for update')))->toBe([]);
        } finally {
            Schema::dropIfExists('cache');
        }
    })->with(['account', 'gateway']);

    test('the session boundary invalidates outstanding attempts and confirmation', function (): void {
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        app(StepUpService::class)->invalidateSession('1', session()->getId());
        $this->postJson('/user/step-up/begin')->assertForbidden();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertForbidden();
        $this->getJson('/test-security')->assertStatus(423);
    });

    test('a step-up attempt claimed immediately before session invalidation cannot confirm', function (): void {
        $sessionId = session()->getId();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $hasInvalidated = false;
        Event::listen(TransactionCommitted::class, static function () use ($sessionId, &$hasInvalidated): void {
            if (! $hasInvalidated) {
                $hasInvalidated = true;
                app(StepUpService::class)->invalidateSession('1', $sessionId);
            }
        });

        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])
            ->assertForbidden()->assertExactJson(['code' => 'step_up_verify_caller_denied']);
        expect(stepUpProduct()->audit)->not->toContain(['verify.succeeded', Method::Password, null, null]);
    });

    test('the configured session guard logout clears step-up state', function (): void {
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        event(new Logout('another-guard', new FakeAuthenticatable));
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk();
        event(new Logout('web', new FakeAuthenticatable));
        $this->getJson('/test-security')->assertStatus(423);
    });

    test('pruning expires transient records without lowering the consecutive failure budget', function (): void {
        $this->freezeTime();
        $store = app(StepUpStoreService::class);
        $store->write('1', static function (StepUpStateService $state): void {
            $state->put('code-window', true, now()->getTimestamp() + 1);
            $state->put('factor:password', 100);
        });
        $store->write('2', static function (StepUpStateService $state): void {
            $state->put('code-window', true, now()->getTimestamp() + 1);
        });
        $this->travel(1)->seconds();
        $this->artisan('access:prune-step-up', ['--dry-run' => true])->expectsOutput('2')->assertSuccessful();
        expect(DB::table(StepUpStoreService::TABLE)->count())->toBe(2);
        $this->artisan('access:prune-step-up')->assertSuccessful();
        expect(DB::table(StepUpStoreService::TABLE)->count())->toBe(1)
            ->and(DB::table(StepUpStoreService::TABLE)->value('expires_at'))->toBeNull();
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertTooManyRequests();
    });

    test('step-up pruning retains unexpired entries and advances the next cleanup deadline', function (): void {
        $this->freezeTime();
        $now = now()->getTimestamp();
        $store = app(StepUpStoreService::class);
        $store->write('1', static function (StepUpStateService $state) use ($now): void {
            $state->put('early', true, $now + 1);
            $state->put('late', true, $now + 3);
            $state->put('factor:password', 4);
        });
        expect(DB::table(StepUpStoreService::TABLE)->value('expires_at'))->toBe(gmdate('Y-m-d H:i:s', $now + 1));
        $this->travel(1)->seconds();
        $this->artisan('access:prune-step-up')->assertSuccessful();
        $row = DB::table(StepUpStoreService::TABLE)->first();
        expect($row->expires_at)->toBe(gmdate('Y-m-d H:i:s', $now + 3))
            ->and(array_keys(Crypt::decrypt($row->payload)))->toBe(['late', 'factor:password']);
    });

    test('step-up pruning continues past expired state encrypted with a retired key', function (): void {
        $this->freezeTime();
        $expiredAt = now()->subSecond()->format('Y-m-d H:i:s');
        $retired = new Encrypter(random_bytes(32), 'aes-256-cbc');
        DB::table(StepUpStoreService::TABLE)->insert([
            ['account_key' => str_repeat('0', 64), 'payload' => $retired->encrypt([]), 'expires_at' => $expiredAt],
            ['account_key' => str_repeat('a', 64), 'payload' => Crypt::encrypt([]), 'expires_at' => $expiredAt],
        ]);

        $this->artisan('access:prune-step-up')->assertSuccessful();

        expect(DB::table(StepUpStoreService::TABLE)->count())->toBe(0);
    });

    test('recovered sign-in cannot create a step-up attempt', function (): void {
        stepUpProduct()->factors = new StepUpFactorsData('initial', hasPassword: true, isRecoveredSession: true);
        $this->postJson('/user/step-up/begin')->assertForbidden();
    });

    test('a replacement recovery proof works once with confirmed TOTP on linked and local accounts', function (?string $issuer, ?string $subject, array $methods): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, hasTotp: true, passkeyIds: ['lost-key'], issuer: $issuer, subject: $subject, hasRecoveryCode: true, totpGeneration: 'totp');
        $fixture->action = new StepUpActionData('change-password', 'change', Requirement::Strong);
        $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertForbidden();
        $fixture->action = new StepUpActionData('replacement-passkey', 'replacement', Requirement::ReplacePasskey);
        $this->postJson('/user/step-up/begin')->assertOk()->assertExactJson(['methods' => $methods]);

        if ($issuer !== null && $subject !== null) {
            $state = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
            $fixture->identity = new StepUpIdentityData($issuer, $subject, $fixture->oidcParameters['nonce'], now()->getTimestamp(), amr: ['pwd']);
            $this->get('/user/step-up/callback?'.http_build_query(['state' => $state, 'code' => 'example-code']))
                ->assertUnprocessable()->assertSessionMissing(StepUpService::CALLBACK_PROOF);
        }

        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertOk()->json('attempt');
        $secondAttempt = $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertOk()->json('attempt');
        $fixture->isImpersonated = true;
        $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertForbidden();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'test-recovery-code'])->assertForbidden();
        expect($fixture->hasRecoveryCode)->toBeTrue();
        $fixture->isImpersonated = false;
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'test-recovery-code'])->assertOk()
            ->assertJsonPath('method', 'recovery_code')->assertSessionMissing('auth.password_confirmed_at')->json('proof');
        $this->postJson('/user/step-up/verify', ['attempt' => $secondAttempt, 'code' => 'test-recovery-code'])->assertUnprocessable();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, hasTotp: true, passkeyIds: ['lost-key'], issuer: $issuer, subject: $subject, totpGeneration: 'totp');
        $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertForbidden();
        $fixture->action = new StepUpActionData('change-password', 'change', Requirement::Strong);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $fixture->action = new StepUpActionData('replacement-passkey', 'replacement', Requirement::ReplacePasskey);
        $fixture->isImpersonated = true;
        $this->postJson('/test-mutation', ['proof' => $proof])->assertForbidden();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
        $fixture->isImpersonated = false;
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        expect(DB::table('step_up_test_changes')->count())->toBe(1);
    })->with([
        'local account' => [null, null, ['recovery_code']],
        'SSO-linked account' => ['https://idp.example.test', 'linked', ['identity_provider', 'recovery_code']],
    ]);

    test('five failures across methods end only the current session and notify the user', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: true, hasTotp: true, totpGeneration: 'totp-1');
        $sessionId = session()->getId();
        $csrf = session()->token();
        $guard = Auth::guard('web');
        $user = new class extends FakeAuthenticatable
        {
            public string $rememberToken = 'old-remember-token';

            public function getRememberToken(): string
            {
                return $this->rememberToken;
            }

            public function setRememberToken($value): void
            {
                $this->rememberToken = $value;
            }
        };
        $provider = Mockery::mock(UserProvider::class);
        $provider->shouldReceive('updateRememberToken')->once()->with($user, Mockery::on(
            static fn (string $token): bool => $token !== 'old-remember-token' && strlen($token) === 60,
        ));
        $guard->setProvider($provider);
        $this->actingAs($user, 'web')->withCookie($guard->getRecallerName(), '1|old-remember-token|password-hash');

        foreach (['password', 'totp', 'password', 'totp', 'password'] as $index => $method) {
            $attempt = $this->postJson('/user/step-up/begin', ['method' => $method])->assertOk()->json('attempt');
            $response = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'invalid-code', 'password' => 'invalid-password'])
                ->assertStatus($index === 4 ? 401 : 422);
        }

        $response->assertExactJson(['code' => 'step_up_session_terminated'])->assertCookieExpired($guard->getRecallerName());
        $prefix = StepUpSessionService::prefix($sessionId);
        $store = app(StepUpStoreService::class);
        expect($fixture->notifications)->toBe(1)
            ->and($fixture->audit)->toContain(['verify.session_terminated', Method::Password, null, null])
            ->and(session()->getId())->not->toBe($sessionId)
            ->and(session()->token())->toBeString()->not->toBeEmpty()->not->toBe($csrf)
            ->and($store->write('1', static fn (StepUpStateService $state): ?bool => $state->get($prefix.'terminated')))->toBeTrue();
        $this->assertGuest('web');
        $this->postJson('/user/step-up/begin')->assertForbidden();
    });

    test('begin and verify report independent policy and throttle denials', function (): void {
        $this->freezeTime();
        $this->postJson('/user/step-up/begin', ['context' => 'unknown'])->assertForbidden()
            ->assertExactJson(['code' => 'step_up_begin_context_denied']);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()
            ->assertJsonPath('expires_in', 300)->json('attempt');
        config(['cache.default' => 'array']);

        for ($count = 0; $count < 10; $count++) {
            $fresh = $count === 0 ? $attempt : $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
            $this->postJson('/user/step-up/verify', ['attempt' => $fresh, 'password' => 'test-password'])->assertOk();
        }
        $fresh = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $fresh])->assertTooManyRequests()
            ->assertExactJson(['code' => 'step_up_verify_throttled']);
        $this->travel(60)->seconds();
        $this->postJson('/user/step-up/verify', ['attempt' => $fresh, 'password' => 'test-password'])->assertOk();
        expect(stepUpProduct()->audit)->toContain(
            ['begin.context_denied', null, null, null],
            ['begin.succeeded', Method::Password, null, null],
            ['verify.succeeded', Method::Password, null, null],
            ['verify.throttled', null, null, null],
        );
    });

    test('step-up verifies the live context even after a valid begin', function (string $change): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password', 'context' => 'context'])->assertOk()->json('attempt');
        match ($change) {
            'denied' => $fixture->deniesAction = true,
            'target' => $fixture->action = new StepUpActionData('security', 'other', Requirement::Recent, continuation: '/security'),
            'version' => $fixture->factors = new StepUpFactorsData('new', true),
            'method' => $fixture->factors = new StepUpFactorsData('initial', false),
            'clock rewind' => $this->travel(-1)->seconds(),
        };
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])
            ->assertUnprocessable()->assertExactJson(['code' => 'step_up_verification_failed']);
        expect($fixture->audit)->toContain(['verify.context_denied', Method::Password, null, null]);
    })->with(['denied', 'target', 'version', 'method', 'clock rewind']);

    test('step-up denies an attempt that expires while rechecking context', function (): void {
        $this->freezeTime();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        stepUpProduct()->beforeFactors = fn () => $this->travel(300)->seconds();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertUnprocessable();
        expect(stepUpProduct()->audit)->toContain(['verify.context_denied', Method::Password, null, null]);
    });

    test('step-up enforces the passkey deadline after claim and handles missing assertions', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, passkeyIds: ['key-id'], webauthnHandle: 'handle');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt])->assertUnprocessable();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()->json('attempt');
        $fixture->beforeFactors = fn () => $this->travel(120)->seconds();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion()])
            ->assertUnprocessable();
        expect($fixture->audit)->toContain(['verify.context_denied', Method::Passkey, null, null]);
    });

    test('step-up excludes a locked method even when another option remains available', function (): void {
        stepUpProduct()->factors = new StepUpFactorsData('initial', true, true, totpGeneration: 'totp');
        app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state) => $state->put('factor:password', 100));
        $this->postJson('/user/step-up/begin')->assertOk()->assertJsonPath('methods', ['totp']);
        $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertTooManyRequests()
            ->assertExactJson(['code' => 'step_up_begin_authenticator_locked']);
    });

    test('step-up checks the per-key ceiling again after issuing a challenge', function (): void {
        stepUpProduct()->factors = new StepUpFactorsData('initial', false, passkeyIds: ['key-id'], webauthnHandle: 'handle');
        $store = app(StepUpStoreService::class);
        $key = 'factor:passkey:'.hash('sha256', 'key-id');
        $store->write('1', static fn (StepUpStateService $state) => $state->put($key, 99));
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'passkey'])->assertOk()
            ->assertJsonPath('public_key.timeout', 120000)->json('attempt');
        $store->write('1', static fn (StepUpStateService $state) => $state->put($key, 100));
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion()])->assertTooManyRequests()
            ->assertExactJson(['code' => 'step_up_verify_authenticator_locked']);
    });

    test('step-up records the factor that failed a combined verification', function (bool $validPassword): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('delete-account', 'user:1', Requirement::Strong);
        $fixture->factors = new StepUpFactorsData('initial', true, true, totpGeneration: 'totp');
        $store = app(StepUpStoreService::class);
        $store->write('1', static function (StepUpStateService $state): void {
            $state->put('factor:password', 98);
            $state->put('factor:totp', 98);
        });
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password_and_totp'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', [
            'attempt' => $attempt,
            'password' => $validPassword ? 'test-password' : 'wrong',
            'code' => $validPassword ? 'wrong' : '123456',
        ])->assertUnprocessable();
        expect($store->write('1', static fn (StepUpStateService $state): array => [$state->get('factor:password'), $state->get('factor:totp')]))
            ->toBe($validPassword ? [null, 99] : [99, 98]);
        expect(app(StepUpService::class)->verifySignInTotp(Request::create('/login'), new FakeAuthenticatable, '123456'))->toBeTrue();
        expect($fixture->audit)->not->toContain(['sign_in.otp_replay', Method::Totp, null, null]);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password_and_totp'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'code' => '123456'])->assertUnprocessable();
        expect($fixture->audit)->toContain(['verify.otp_replay', Method::PasswordAndTotp, null, null]);
        expect(app(StepUpService::class)->verifySignInTotp(Request::create('/login'), new FakeAuthenticatable, '123456'))->toBeFalse();
        expect($fixture->audit)->toContain(['sign_in.otp_replay', Method::Totp, null, null]);
    })->with([true, false]);

    test('sign-in TOTP needs an actual confirmed factor and distinguishes an invalid code from replay', function (): void {
        $fixture = stepUpProduct();
        $service = app(StepUpService::class);
        $request = Request::create('/login');
        $user = new FakeAuthenticatable;
        $fixture->factors = new StepUpFactorsData('initial', true, totpGeneration: 'totp');
        expect($service->verifySignInTotp($request, $user, '123456'))->toBeFalse();
        $fixture->factors = new StepUpFactorsData('initial', true, true, totpGeneration: 'totp');
        expect($service->verifySignInTotp($request, $user, 'invalid'))->toBeFalse()
            ->and($fixture->audit)->toBe([]);
    });

    test('step-up verification requires credential fields before forwarding to the product', function (Method $method): void {
        $fixture = stepUpProduct();
        $fixture->acceptedPassword = '';
        $fixture->factors = match ($method) {
            Method::Password => new StepUpFactorsData('initial', true),
            Method::Totp => new StepUpFactorsData('initial', false, true, totpGeneration: 'totp'),
            Method::RecoveryCode => new StepUpFactorsData('initial', false, passkeyIds: ['lost-key'], hasRecoveryCode: true),
        };

        if ($method === Method::RecoveryCode) {
            $fixture->action = new StepUpActionData('replacement', 'enrollment', Requirement::ReplacePasskey);
        }

        $attempt = $this->postJson('/user/step-up/begin', ['method' => $method->value])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt])->assertUnprocessable();
        expect($fixture->audit)->toContain(['verify.validation_failed', $method, null, null]);
    })->with([Method::Password, Method::Totp, Method::RecoveryCode]);

    test('successful step-up clears consecutive failures for its authenticators only', function (Method $method, ?int $expectedTotpFailures): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', true, true, totpGeneration: 'totp');

        if ($method === Method::PasswordAndTotp) {
            $fixture->action = new StepUpActionData('email-change', 'draft', Requirement::Strong);
        }
        $store = app(StepUpStoreService::class);
        $store->write('1', static function (StepUpStateService $state): void {
            $state->put('factor:password', 99);
            $state->put('factor:totp', 99);
        });
        $attempt = $this->postJson('/user/step-up/begin', ['method' => $method->value])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'code' => '123456'])->assertOk();
        expect($store->write('1', static fn (StepUpStateService $state): array => [$state->get('factor:password'), $state->get('factor:totp')]))
            ->toBe([null, $expectedTotpFailures]);
    })->with([[Method::Password, 99], [Method::PasswordAndTotp, null]]);

    test('unbound callbacks and verification submissions leave the session and live attempts alone', function (): void {
        $this->freezeTime();
        $sessionId = session()->getId();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');

        foreach (['', '?state=invalid', '?state%5B%5D=invalid', '?state='.str_repeat('f', 64), '?state='.$attempt] as $query) {
            $this->getJson('/user/step-up/callback'.$query)->assertUnprocessable()
                ->assertExactJson(['code' => 'step_up_verification_failed']);
        }

        for ($count = 0; $count < 11; $count++) {
            $this->postJson('/user/step-up/verify', ['attempt' => 'invalid'])->assertUnprocessable();
        }

        $prefix = StepUpSessionService::prefix($sessionId);
        $store = app(StepUpStoreService::class);
        expect($store->write('1', static fn (StepUpStateService $state): mixed => $state->get($prefix.'failures')))->toBeNull()
            ->and(stepUpProduct()->notifications)->toBe(0)
            ->and(stepUpProduct()->audit)->toContain(['verify.replay_or_expiry', null, null, null]);
        $this->assertAuthenticated('web');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk();
    });

    test('only a bound IdP failure counts once even if the callback is repeated', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt])->assertUnprocessable();
        $callback = '/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'invalid-code']);
        $this->getJson($callback)->assertUnprocessable();
        $this->getJson($callback)->assertUnprocessable();

        $prefix = StepUpSessionService::prefix(session()->getId());
        expect(app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): mixed => $state->get($prefix.'failures')))->toBe(1)
            ->and($fixture->audit)->toContain(['verify.validation_failed', Method::IdentityProvider, null, null]);
    });

    test('unbound callbacks cap account audits and leave valid provider confirmation usable', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $unknown = '/user/step-up/callback?state='.str_repeat('f', 64);
        $replay = ['verify.replay_or_expiry', null, null, null];

        foreach (range(0, 10) as $index) {
            $url = $index % 2 === 0 ? $unknown : '/user/step-up/callback';
            $this->getJson($url)->assertUnprocessable()->assertExactJson(['code' => 'step_up_verification_failed']);
        }
        expect(array_filter($fixture->audit, static fn (array $entry): bool => $entry === $replay))->toHaveCount(5)
            ->and($fixture->notifications)->toBe(0);

        $prefix = StepUpSessionService::prefix(session()->getId());
        expect(app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): mixed => $state->get($prefix.'failures')))->toBeNull();
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp());
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))->assertRedirect('/security');
        expect($fixture->audit)->toContain(['verify.succeeded', Method::IdentityProvider, null, null]);
    });

    test('refused callbacks share the unauthenticated IP audit limit', function (): void {
        $fixture = stepUpProduct();
        $fixture->isImpersonated = true;
        $limiter = app(StepUpRateLimitService::class);
        $request = Request::create('/user/step-up/callback', server: ['REMOTE_ADDR' => '127.0.0.1']);

        foreach (range(1, 100) as $index) {
            expect($limiter->allowsUnboundCallbackAudit($request, null))->toBeTrue();
        }

        $this->getJson('/user/step-up/callback')->assertForbidden()->assertExactJson(['code' => 'step_up_verify_caller_denied']);
        expect($fixture->audit)->toBe([]);
        $this->postJson('/user/step-up/verify')->assertForbidden();
        expect($fixture->audit)->toBe([['verify.caller_denied', null, null, null]]);
    });

    test('step-up session failures expire with the session lifetime independently of account failures', function (): void {
        $this->freezeTime();
        config(['session.lifetime' => 17]);
        $prefix = StepUpSessionService::prefix(session()->getId());
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'invalid-password'])->assertUnprocessable();
        $read = static fn (): array => app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): array => [
            $state->get($prefix.'failures'), $state->get('factor:password'),
        ]);
        $this->travel(17 * 60 - 1)->seconds();
        expect($read())->toBe([1, 1]);
        $this->travel(1)->seconds();
        expect($read())->toBe([null, 1]);
    });

    test('step-up clamps IdP evidence time and cryptographically binds PKCE to the callback', function (int $offset): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $fixture->action = new StepUpActionData('link', 'draft', Requirement::Strong, typedName: 'Example', freshness: 45, continuation: '/security');
        $now = now()->getTimestamp();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider', 'typed_name' => 'Example'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], $now + $offset, amr: ['hwk']);
        $response = $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))
            ->assertRedirect('/security')->assertSessionHas(StepUpService::CALLBACK_PROOF);
        [$issuer, $redirectUri, $verifier] = $fixture->oidcExchange;
        $proof = session(StepUpService::CALLBACK_PROOF);
        $prefix = StepUpSessionService::prefix(session()->getId());
        $record = app(StepUpStoreService::class)->write('1', static fn (StepUpStateService $state): mixed => $state->get($prefix.'proof:'.hash('sha256', $proof)));
        expect($issuer)->toBe('https://idp.example.test')
            ->and($redirectUri)->toBe(route('access.step-up.callback'))
            ->and($verifier)->toMatch('/\A[0-9a-f]{64}\z/')
            ->and($fixture->oidcParameters['nonce'])->toMatch('/\A[0-9a-f]{64}\z/')
            ->and($fixture->oidcParameters['code_challenge'])->toBe(rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='))
            ->and($record->verifiedAt)->toBe(min($now, $now + $offset));
        $response->assertSessionMissing('auth.password_confirmed_at');
    })->with([-30, 30]);

    test('IdP step-up refuses evidence exactly at a stricter actions expiry', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $fixture->action = new StepUpActionData('read', 'target', Requirement::Recent, freshness: 20);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp() - 20);
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))->assertUnprocessable();
        expect($fixture->audit)->toContain(['verify.expired', Method::IdentityProvider, null, null]);
    });

    test('IdP step-up refuses malformed and missing callback codes and unrelated identity evidence', function (mixed $code, bool $matchingNonce): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $matchingNonce ? $fixture->oidcParameters['nonce'] : 'other', now()->getTimestamp());
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => $code]))->assertUnprocessable();
    })->with([[null, true], [[], true], [['invalid'], true], ['', true], ['wrong-code', true], ['example-code', false]]);

    test('local step-up validates credential input length before forwarding the secret', function (): void {
        $fixture = stepUpProduct();
        $fixture->acceptedPassword = str_repeat('x', 4096);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => $fixture->acceptedPassword])->assertOk();
        $fixture->acceptedPassword .= 'x';
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => $fixture->acceptedPassword])->assertUnprocessable();
    });

    test('step-up protection denies forbidden callers and audits before any mutation', function (): void {
        stepUpProduct()->isImpersonated = true;
        $this->postJson('/test-mutation', ['proof' => 'opaque'])->assertForbidden();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
        expect(stepUpProduct()->audit)->toContain(['protected.caller_denied', null, null, null]);
    });

    test('step-up protects writes without using a write as the confirmation continuation', function (): void {
        $this->withSession(['url.intended' => '/original']);
        Route::middleware(['web', RequireStepUpMiddleware::class])->post('test-protected-write', static fn () => response()->noContent());
        $this->post('/test-protected-write')->assertRedirect(route('password.confirm'))
            ->assertHeader('Cache-Control', 'no-store, private')->assertSessionHas('url.intended', '/original');
    });

    test('step-up protection rechecks action policy and factor state on reusable receipts', function (string $change): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('security', 'read', Requirement::Recent, freshness: 45);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk()
            ->assertJsonPath('expires_at', now()->getTimestamp() + 45);
        $this->getJson('/test-security')->assertNoContent();

        match ($change) {
            'denied' => $fixture->deniesAction = true,
            'requires action proof' => $fixture->action = new StepUpActionData('security', 'read', Requirement::Recent, requiresSingleUse: true),
            'authentication changed' => $fixture->factors = new StepUpFactorsData('changed', true),
            'factor mode recovered' => $fixture->factors = new StepUpFactorsData('initial', true, isRecoveredSession: true),
            'method unavailable' => $fixture->factors = new StepUpFactorsData('initial', false),
            'clock rewind' => $this->travel(-1)->seconds(),
            'shorter policy' => $this->travel(45)->seconds(),
        };
        $this->getJson('/test-security')->assertStatus(423)->assertHeader('Cache-Control', 'no-store, private');
    })->with(['denied', 'requires action proof', 'authentication changed', 'factor mode recovered', 'method unavailable', 'clock rewind', 'shorter policy']);

    test('step-up rejects a protected proof at its boundary without executing the operation', function (): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('pii', 'draft', Requirement::Recent, requiresSingleUse: true, freshness: 30);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk()
            ->assertJsonPath('expires_at', now()->getTimestamp() + 30)->json('proof');
        $this->travel(30)->seconds();
        Schema::create('step_up_test_audits', static fn (Blueprint $table) => $table->string('event'));
        $fixture->afterAudit = static function (string $event): void {
            DB::table('step_up_test_audits')->insert(['event' => $event]);
        };

        try {
            $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
            expect(DB::table('step_up_test_changes')->count())->toBe(0)
                ->and(DB::table('step_up_test_audits')->pluck('event')->all())->toBe(['protected.proof_denied']);
        } finally {
            Schema::dropIfExists('step_up_test_audits');
        }
    });

    test('provider proof verification and consumption enforce strong assurance for account changes', function (string $purpose, ?string $acr, array $amr, bool $isAllowed, bool $hasTotp = false): void {
        $fixture = stepUpProduct();
        $issuer = 'https://idp.example.test';
        config(['access.step_up.oidc_mfa_acr' => [$issuer => ['urn:example:mfa']]]);
        $fixture->factors = new StepUpFactorsData('initial', false, $hasTotp, totpGeneration: $hasTotp ? 'totp' : null, issuer: $issuer, subject: 'linked');
        $fixture->action = new StepUpActionData($purpose, 'draft', Requirement::StrongOrPasswordOnly, requiresSingleUse: true, continuation: '/security');

        $this->postJson('/user/step-up/begin')->assertOk()->assertExactJson(['methods' => ['identity_provider']]);
        $this->postJson('/user/step-up/begin', ['method' => 'totp'])->assertForbidden();
        $state = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData($issuer, 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp(), $acr, $amr);
        $response = $this->get('/user/step-up/callback?'.http_build_query(['state' => $state, 'code' => 'example-code']));

        if (! $isAllowed) {
            $response->assertUnprocessable()->assertSessionMissing(StepUpService::CALLBACK_PROOF);
            expect(DB::table('step_up_test_changes')->count())->toBe(0);

            return;
        }

        $response->assertRedirect('/security')->assertSessionHas(StepUpService::CALLBACK_PROOF);
        $proof = session(StepUpService::CALLBACK_PROOF);

        if ($acr !== null) {
            config(['access.step_up.oidc_mfa_acr' => []]);
            $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
            config(['access.step_up.oidc_mfa_acr' => [$issuer => ['urn:example:mfa']]]);
        }
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
    })->with(['change-email', 'delete-account'])->with([
        'SSO-only with MFA AMR' => [null, ['mfa'], true],
        'SSO-only with hardware-key AMR' => [null, ['hwk'], true],
        'SSO-only with issuer-agreed ACR' => ['urn:example:mfa', [], true],
        'SSO-only with password AMR' => [null, ['pwd'], false],
        'SSO-only with software-key AMR' => [null, ['swk'], false],
        'SSO-only with one-time-password AMR' => [null, ['otp'], false],
        'enrolled TOTP with strong AMR' => [null, ['mfa'], true, true],
        'enrolled TOTP with issuer-agreed ACR' => ['urn:example:mfa', [], true, true],
        'enrolled TOTP with missing AMR and ACR' => [null, [], false, true],
        'enrolled TOTP with weak AMR and ACR' => ['urn:example:basic', ['pwd'], false, true],
    ]);

    test('account changes reject an outstanding SSO password-only proof', function (string $purpose): void {
        $fixture = stepUpProduct();
        $issuer = 'https://idp.example.test';
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: $issuer, subject: 'linked');
        $fixture->action = new StepUpActionData($purpose, 'draft', Requirement::StrongOrPasswordOnly, requiresSingleUse: true);
        $now = now()->getTimestamp();
        $identity = new StepUpIdentityData($issuer, 'linked', 'nonce', $now, amr: ['pwd']);
        $confirmation = new StepUpConfirmationData(Method::IdentityProvider, 'initial', $now, $fixture->action, $identity);
        $proof = str_repeat('a', 64);
        $key = StepUpSessionService::prefix(session()->getId()).'proof:'.hash('sha256', $proof);

        app(StepUpStoreService::class)->write('1', static function (StepUpStateService $state) use ($key, $confirmation, $now): void {
            $state->put($key, $confirmation, $now + StepUpService::FRESHNESS);
        });

        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
    })->with(['change-email', 'delete-account']);

    test('a linked account can confirm a password change with its local password', function (): void {
        $fixture = stepUpProduct();
        $issuer = 'https://idp.example.test';
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: true, issuer: $issuer, subject: 'linked');
        $fixture->action = new StepUpActionData('change-password', 'draft', Requirement::StrongOrPasswordOnly, continuation: '/security');

        $this->postJson('/user/step-up/begin')->assertOk()->assertExactJson(['methods' => ['password', 'identity_provider']]);
        $state = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData($issuer, 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp(), amr: ['pwd']);
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $state, 'code' => 'example-code']))
            ->assertUnprocessable()->assertSessionMissing(StepUpService::CALLBACK_PROOF);

        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])
            ->assertOk()->assertJsonPath('method', 'password')->json('proof');
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
    });

    test('step-up protection rechecks IdP linkage and assurance on every access', function (string $changed): void {
        $this->freezeTime();
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'linked');
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'identity_provider'])->assertOk()->json('attempt');
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp());
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))->assertRedirect('/security');
        $this->getJson('/test-security')->assertNoContent();
        match ($changed) {
            'issuer' => $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://other.example.test', subject: 'linked'),
            'subject' => $fixture->factors = new StepUpFactorsData('initial', false, issuer: 'https://idp.example.test', subject: 'different'),
            'assurance' => $fixture->acceptsAssurance = false,
        };
        $this->getJson('/test-security')->assertStatus(423);
    })->with(['issuer', 'subject', 'assurance']);

    test('step-up recovery proof is invalidated when no passkey remains enrolled', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', false, passkeyIds: ['lost-key'], hasRecoveryCode: true);
        $fixture->action = new StepUpActionData('replacement', 'enrollment', Requirement::ReplacePasskey);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'test-recovery-code'])->assertOk()->json('proof');
        $fixture->factors = new StepUpFactorsData('initial', false);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        expect(DB::table('step_up_test_changes')->count())->toBe(0)
            ->and($fixture->audit)->toContain(['protected.proof_denied', Method::RecoveryCode, null, null]);
    });

    test('step-up invalidation isolates the current browser session from another session for that account', function (): void {
        $this->freezeTime();
        $store = app(StepUpStoreService::class);
        $sessionId = session()->getId();
        $old = StepUpSessionService::prefix($sessionId);
        $other = StepUpSessionService::prefix(str_repeat('R', 40));
        $store->write('1', static function (StepUpStateService $state) use ($old, $other): void {
            $state->put($old.'recent', true);
            $state->put($other.'recent', true);
        });
        expect($old)->toBe('session:'.hash_hmac('sha256', $sessionId, Crypt::getKey()).':');
        app(StepUpService::class)->invalidateSession('1', $sessionId);
        expect($store->write('1', static fn (StepUpStateService $state) => $state->get($old.'recent')))->toBeNull()
            ->and($store->write('1', static fn (StepUpStateService $state) => $state->get($other.'recent')))->toBeTrue()
            ->and($store->write('1', static fn (StepUpStateService $state) => $state->get($old.'terminated')))->toBeTrue();
        $this->travel(300)->seconds();
        expect($store->write('1', static fn (StepUpStateService $state) => $state->get($old.'terminated')))->toBeNull();
    });
});

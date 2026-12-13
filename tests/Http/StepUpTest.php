<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\SessionGuard;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\Migrations\Migrator;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Qiick\Access\Enums\StepUpRequirementEnum as Requirement;
use Qiick\Access\Http\Middleware\RequireStepUpMiddleware;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Laravel\StepUpServiceProvider;
use Qiick\Access\StepUp\StepUpProtectionService;
use Qiick\Access\StepUp\StepUpService;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\FakeStepUpProductService;

function stepUpProduct(): FakeStepUpProductService
{
    return app(FakeStepUpProductService::class);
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
    expect(fn () => $this->app->register(StepUpServiceProvider::class))->toThrow(RuntimeException::class, 'Step-up requires a product binding');
});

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
        $this->getJson('/test-security')->assertStatus(423);
        $this->postJson('/user/step-up/begin')->assertOk()->assertJsonPath('methods', ['password']);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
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

    test('password-only action proof matches the typed name and rolls back with the mutation', function (): void {
        $fixture = stepUpProduct();
        $fixture->action = new StepUpActionData('delete-account', 'user:1', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $body = ['method' => 'password', 'context' => 'context'];
        $attempt = $this->postJson('/user/step-up/begin', $body)->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Wrong'])->assertUnprocessable();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Example'])->assertUnprocessable();
        $attempt = $this->postJson('/user/step-up/begin', $body)->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password', 'typed_name' => 'Example'])
            ->assertOk()->assertSessionMissing('auth.password_confirmed_at')->json('proof');

        $fixture->action = new StepUpActionData('delete-account', 'user:2', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $fixture->action = new StepUpActionData('delete-account', 'user:1', Requirement::StrongOrPasswordOnly, typedName: 'Example');
        $this->postJson('/test-mutation', ['proof' => $proof, 'fails' => true])->assertServerError();
        expect(DB::table('step_up_test_changes')->count())->toBe(0);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
    });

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
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'assertion' => stepUpAssertion()])
            ->assertOk()->assertJsonPath('method', 'passkey');
        expect($fixture->audit)->toContain(['verify.succeeded', Method::Passkey, true, true]);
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
        $fixture->identity = new StepUpIdentityData('https://idp.example.test', 'linked', $fixture->oidcParameters['nonce'], now()->getTimestamp());
        $this->get('/user/step-up/callback?'.http_build_query(['state' => $attempt, 'code' => 'example-code']))
            ->assertRedirect('/')->assertHeader('Cache-Control', 'no-store, private')->assertSessionHas(StepUpService::CALLBACK_PROOF);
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

    test('the session boundary invalidates outstanding attempts and confirmation', function (): void {
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertOk();
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'password'])->assertOk()->json('attempt');
        app(StepUpService::class)->invalidateSession('1', session()->getId());
        $this->postJson('/user/step-up/begin')->assertForbidden();
        $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'password' => 'test-password'])->assertForbidden();
        $this->getJson('/test-security')->assertStatus(423);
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

    test('recovered sign-in cannot create a step-up attempt', function (): void {
        stepUpProduct()->factors = new StepUpFactorsData('initial', hasPassword: true, isRecoveredSession: true);
        $this->postJson('/user/step-up/begin')->assertForbidden();
    });

    test('a replacement recovery proof confers no reusable confirmation', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, passkeyIds: ['lost-key'], hasRecoveryCode: true);
        $fixture->action = new StepUpActionData('replacement-passkey', 'replacement', Requirement::ReplacePasskey);
        $attempt = $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertOk()->json('attempt');
        $proof = $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'test-recovery-code'])->assertOk()
            ->assertSessionMissing('auth.password_confirmed_at')->json('proof');
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: false, passkeyIds: ['lost-key']);
        $this->postJson('/user/step-up/begin', ['method' => 'recovery_code'])->assertForbidden();
        $fixture->action = new StepUpActionData('change-password', 'change', Requirement::Strong);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertStatus(423);
        $fixture->action = new StepUpActionData('replacement-passkey', 'replacement', Requirement::ReplacePasskey);
        $this->postJson('/test-mutation', ['proof' => $proof])->assertNoContent();
    });

    test('five failures across methods end only the current session and notify the user', function (): void {
        $fixture = stepUpProduct();
        $fixture->factors = new StepUpFactorsData('initial', hasPassword: true, hasTotp: true, totpGeneration: 'totp-1');

        foreach (['password', 'totp', 'password', 'totp', 'password'] as $index => $method) {
            $attempt = $this->postJson('/user/step-up/begin', ['method' => $method])->assertOk()->json('attempt');
            $this->postJson('/user/step-up/verify', ['attempt' => $attempt, 'code' => 'invalid-code', 'password' => 'invalid-password'])
                ->assertStatus($index === 4 ? 401 : 422);
        }

        expect($fixture->notifications)->toBe(1)
            ->and($fixture->audit)->toContain(['verify.session_terminated', Method::Password, null, null]);
        $this->assertGuest('web');
        $this->postJson('/user/step-up/begin')->assertForbidden();
    });
});

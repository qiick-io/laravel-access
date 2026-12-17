<?php

declare(strict_types=1);

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\StepUp\StepUpSessionService;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\FakeStepUpProductService;

test('step-up requires a server-side session belonging to the authenticated browser actor', function (mixed $stored, mixed $guardId, mixed $actorId, ActorKindEnum $kind, bool $isAllowed): void {
    config(['session.driver' => 'array']);
    $request = Request::create('/step-up');
    $guard = Auth::guard('web');
    expect($guard)->toBeInstanceOf(SessionGuard::class);
    $actor = Mockery::mock(ActorResolverContract::class);
    $fakeIdentity = static function (mixed $id): ?Authenticatable {
        if ($id === null) {
            return null;
        }

        if (is_int($id) || is_string($id)) {
            return new FakeAuthenticatable($id);
        }

        return Mockery::mock(Authenticatable::class)->shouldReceive('getAuthIdentifier')->andReturn($id)->getMock();
    };
    $actor->shouldReceive('current')->andReturn(new ActorContextData($kind, $fakeIdentity($actorId)));
    $user = $fakeIdentity($guardId);

    if ($user !== null) {
        $guard->setUser($user);
    } else {
        $provider = Mockery::mock(UserProvider::class);
        $provider->shouldReceive('retrieveById')->with($stored)->andReturnNull();
        $guard->setProvider($provider);
    }
    session()->put($guard->getName(), $stored);
    $request->setLaravelSession(session()->driver());
    $result = (new StepUpSessionService(Auth::getFacadeRoot(), $actor, new FakeStepUpProductService))->resolve($request);

    if ($isAllowed) {
        expect($result?->userId)->toBe((string) $stored);
    } else {
        expect($result)->toBeNull();
    }
})->with([
    'matching integer user' => [1, 1, 1, ActorKindEnum::WebSession, true],
    'equivalent integer and string user' => [1, '1', '1', ActorKindEnum::WebSession, true],
    'matching string user' => ['browser', 'browser', 'browser', ActorKindEnum::WebSession, true],
    'unattended with no actor user' => [1, 1, null, ActorKindEnum::Unattended, true],
    'missing stored login' => [null, 1, 1, ActorKindEnum::WebSession, false],
    'malformed stored login' => [[1], 1, 1, ActorKindEnum::WebSession, false],
    'missing guard login' => [1, null, 1, ActorKindEnum::WebSession, false],
    'malformed guard login' => [1, [1], 1, ActorKindEnum::WebSession, false],
    'guard login differs' => [1, 2, 1, ActorKindEnum::WebSession, false],
    'missing browser actor login' => [1, 1, null, ActorKindEnum::WebSession, false],
    'malformed browser actor login' => [1, 1, [1], ActorKindEnum::WebSession, false],
    'browser actor login differs' => [1, 1, 2, ActorKindEnum::WebSession, false],
    'API actor with matching login' => [1, 1, 1, ActorKindEnum::OAuthGrant, false],
]);

test('step-up rejects an authenticated guard without session semantics and a request without a session', function (bool $hasSession): void {
    $request = Request::create('/step-up');
    $auth = Mockery::mock(Factory::class);
    $auth->shouldReceive('guard')->with('web')->andReturn($hasSession ? Mockery::mock(Guard::class) : Auth::guard('web'));

    if ($hasSession) {
        $request->setLaravelSession(session()->driver());
    }
    $actor = Mockery::mock(ActorResolverContract::class);
    $actor->shouldReceive('current')->andReturn(new ActorContextData(ActorKindEnum::WebSession, new FakeAuthenticatable));

    expect((new StepUpSessionService($auth, $actor, new FakeStepUpProductService))->resolve($request))->toBeNull();
})->with([true, false]);

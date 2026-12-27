<?php

declare(strict_types=1);

use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Qiick\Access\Testing\FakeAuthorizationResponderService;
use Qiick\Access\Testing\FakeRoleCatalogService;
use Qiick\Access\Testing\FakeTwoFactorPolicy;
use Qiick\Access\Testing\FakeTwoFactorResponderService;
use Qiick\Access\Tests\Support\FakeAuthenticatable;

it('ships the required application contract fakes for downstream tests', function (): void {
    $request = Request::create('/test');
    $user = new FakeAuthenticatable;
    $policy = app(TwoFactorPolicyContract::class);
    $twoFactorResponder = app(TwoFactorResponderContract::class);
    $authorizationResponder = app(AuthorizationResponderContract::class);
    expect($twoFactorResponder)->toBeInstanceOf(FakeTwoFactorResponderService::class)
        ->and($authorizationResponder)->toBeInstanceOf(FakeAuthorizationResponderService::class);

    $enrolment = $twoFactorResponder->enrol($request);
    $unavailable = $twoFactorResponder->unavailable();
    $forbidden = $authorizationResponder->forbidden($request, 'test');

    expect(app(RoleCatalogContract::class)->superAdminRoleName())->toBe('super-admin')
        ->and(new FakeRoleCatalogService('instance-admin')->superAdminRoleName())->toBe('instance-admin')
        ->and($policy->isRequired($user))->toBeFalse()
        ->and($policy->hasUsableFactor($user))->toBeTrue()
        ->and($policy->isAnyMethodEnabled())->toBeTrue()
        ->and($enrolment->getStatusCode())->toBe(302)
        ->and($enrolment->getContent())->toBe('enrol')
        ->and($unavailable->getStatusCode())->toBe(503)
        ->and($unavailable->getContent())->toBe('unavailable')
        ->and($forbidden->getStatusCode())->toBe(403)
        ->and($forbidden->getContent())->toBe('forbidden')
        ->and($twoFactorResponder->responseStatuses())->toBe([302, 503])
        ->and($authorizationResponder->deniedPermissions())->toBe(['test']);
});

it('refuses HTTP requests without a matching fake', function (): void {
    expect(fn () => Http::get('http://127.0.0.1:0/test'))->toThrow(RuntimeException::class, 'without a matching fake');
});

it('refuses processes without a matching fake', function (): void {
    expect(fn () => Process::run(['/nonexistent/laravel-access-test']))->toThrow(RuntimeException::class, 'without a matching fake');
});

it('refuses to build a fake in an application outside a unit-test run', function (string $fake): void {
    $this->app['env'] = 'production';

    expect(fn () => new $fake)->toThrow(LogicException::class, $fake.' is test-only');

    $this->app['env'] = 'testing';
    expect(new $fake)->toBeInstanceOf($fake);
})->with([
    FakeTwoFactorPolicy::class,
    FakeRoleCatalogService::class,
    FakeTwoFactorResponderService::class,
    FakeAuthorizationResponderService::class,
]);

it('builds a fake in a plain unit test without a Laravel application', function (): void {
    $application = Container::getInstance();
    Container::setInstance(new Container);

    try {
        expect(new FakeTwoFactorPolicy)->toBeInstanceOf(FakeTwoFactorPolicy::class);
    } finally {
        Container::setInstance($application);
    }
});

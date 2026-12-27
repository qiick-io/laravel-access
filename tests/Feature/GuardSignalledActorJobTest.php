<?php

declare(strict_types=1);

use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\ActorPayloadStamper;
use Qiick\Access\Laravel\CarriesActorContext;
use Qiick\Access\Testing\TrustApiGuardInConsole;

/*
 * A product that marks API actors with access.api_guards alone (the
 * documented either-signal rule) and never calls AccessContext::enter().
 */
it('stamps a queued job dispatched by a guard-signalled API actor', function (): void {
    config()->set('auth.guards.api', ['driver' => 'token', 'provider' => 'users']);
    config()->set('access.api_guards', ['api']);
    TrustApiGuardInConsole::enable();
    AccessContext::clear();
    auth()->shouldUse('api');

    // The request is an API actor for Gate::before, the middleware and 2FA.
    expect(app(ActorResolverContract::class)->current()->isApiActor())->toBeTrue();

    // The job it dispatches must carry that limit to the worker.
    expect(app(ActorPayloadStamper::class)->stamp())->not->toBe([])
        ->and(CarriesActorContext::forCurrentApiActor())->not->toBe([]);
});

it('keeps the guard-signalled limit in a job that runs without the request', function (): void {
    config()->set('auth.guards.api', ['driver' => 'token', 'provider' => 'users']);
    config()->set('access.api_guards', ['api']);
    TrustApiGuardInConsole::enable();
    AccessContext::clear();
    auth()->shouldUse('api');
    $payload = app(ActorPayloadStamper::class)->stamp();

    // The worker has no guard signal, only the payload.
    auth()->shouldUse('web');
    app(ActorPayloadStamper::class)->beginJob($payload, 'database');

    expect(app(ActorResolverContract::class)->current()->kind)->toBe(ActorKindEnum::ApiKey);
});

it('keeps the entered API actor when a product resolver reports none', function (): void {
    $this->app->instance(ActorResolverContract::class, new class implements ActorResolverContract
    {
        public function current(): ActorContextData
        {
            return new ActorContextData(ActorKindEnum::Unattended, null);
        }
    });

    AccessContext::enter(new ActorContextData(ActorKindEnum::OAuthGrant, null, 'grant'));
    expect(app(ActorPayloadStamper::class)->stamp())->toBe([ActorPayloadStamper::PAYLOAD_KEY => ['kind' => 'oauth_grant', 'credential_uuid' => 'grant']]);

    AccessContext::clear();
    expect(app(ActorPayloadStamper::class)->stamp())->toBe([])
        ->and(CarriesActorContext::forCurrentApiActor())->toBe([]);
});

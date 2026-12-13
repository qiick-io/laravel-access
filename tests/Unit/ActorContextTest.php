<?php

declare(strict_types=1);

use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Tests\Support\FakeAuthenticatable;

it('marks api key, oauth grant and public api as API actors', function (ActorKindEnum $kind): void {
    $context = new ActorContextData($kind, new FakeAuthenticatable, '11111111-1111-4111-8111-111111111111');

    expect($context->isApiActor())->toBeTrue();
})->with([
    ActorKindEnum::ApiKey,
    ActorKindEnum::OAuthGrant,
    ActorKindEnum::PublicApi,
]);

it('does not mark web sessions or unattended work as API actors', function (ActorKindEnum $kind): void {
    $context = new ActorContextData($kind, new FakeAuthenticatable);

    expect($context->isApiActor())->toBeFalse();
})->with([
    ActorKindEnum::WebSession,
    ActorKindEnum::Unattended,
]);

it('allows a null user for the public actor', function (): void {
    $context = new ActorContextData(ActorKindEnum::PublicApi, null);

    expect($context->user)->toBeNull()
        ->and($context->isApiActor())->toBeTrue()
        ->and($context->credentialUuid)->toBeNull();
});

it('keeps the credential UUID when provided', function (): void {
    $uuid = '22222222-2222-4222-8222-222222222222';
    $user = new FakeAuthenticatable(42);
    $context = new ActorContextData(ActorKindEnum::ApiKey, $user, $uuid);

    expect($context->kind)->toBe(ActorKindEnum::ApiKey)
        ->and($context->user)->toBe($user)
        ->and($context->credentialUuid)->toBe($uuid);
});

it('exposes every ActorKindEnum case from the design', function (): void {
    expect(array_map(
        static fn (ActorKindEnum $kind): string => $kind->value,
        ActorKindEnum::cases(),
    ))->toBe([
        'web_session',
        'api_key',
        'oauth_grant',
        'public_api',
        'unattended',
    ]);
});

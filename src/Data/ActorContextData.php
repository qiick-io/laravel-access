<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Access\Enums\ActorKindEnum;

/**
 * Typed actor bound by the product authenticator after a credential verifies.
 * Never built from request input (AC4).
 *
 * @api
 */
final readonly class ActorContextData
{
    public function __construct(
        public ActorKindEnum $kind,
        public ?Authenticatable $user,
        public ?string $credentialUuid = null,
    ) {}

    /**
     * ApiKey, OAuthGrant or PublicApi — never receives Gate::before steps 4–5.
     */
    public function isApiActor(): bool
    {
        return match ($this->kind) {
            ActorKindEnum::ApiKey, ActorKindEnum::OAuthGrant, ActorKindEnum::PublicApi => true,
            ActorKindEnum::WebSession, ActorKindEnum::Unattended => false,
        };
    }
}

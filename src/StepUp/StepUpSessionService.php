<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\StepUpSessionData;
use Qiick\Access\Enums\ActorKindEnum;

/**
 * Reject a request before any credential can be presented or consumed.
 *
 * @internal
 */
final class StepUpSessionService
{
    public function __construct(
        private readonly Factory $auth,
        private readonly ActorResolverContract $actors,
        private readonly StepUpProductContract $product,
    ) {}

    public function resolve(Request $request): ?StepUpSessionData
    {
        $actor = $this->actors->current();
        $guard = $this->auth->guard(config()->string('access.step_up.guard'));

        if (! $request->hasSession() || $actor->isApiActor() || ! $guard instanceof SessionGuard
            || $request->headers->has('Authorization') || $request->headers->has('X-Api-Key')
            || ! $this->product->allowsBrowserSession($request)) {
            return null;
        }

        $session = $request->session();
        $sessionUser = $session->get($guard->getName());

        if (! is_string($sessionUser) && ! is_int($sessionUser)) {
            return null;
        }

        $user = $guard->user();
        $identifier = $user?->getAuthIdentifier();
        $actorIdentifier = $actor->user?->getAuthIdentifier();

        if ($user === null || (! is_string($identifier) && ! is_int($identifier)) || (string) $identifier !== (string) $sessionUser
            || ($actor->kind === ActorKindEnum::WebSession && ((! is_string($actorIdentifier) && ! is_int($actorIdentifier)) || (string) $actorIdentifier !== (string) $sessionUser))) {
            return null;
        }

        return new StepUpSessionData($user, $guard, $session, (string) $sessionUser, self::prefix($session->getId()));
    }

    public static function prefix(string $sessionId): string
    {
        return 'session:'.hash_hmac('sha256', $sessionId, Crypt::getKey()).':';
    }
}

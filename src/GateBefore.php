<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;

/**
 * The package's single Gate::before callback (design §3.1). Never returns false;
 * denials come from definitions, Policies and middleware. API actors never reach
 * the super-admin or permission grants (steps 4–5). Dependencies are resolved
 * from the current container on each invoke so a singleton GateBefore cannot
 * pin a scoped EffectivePermissionResolver / ActorResolverContract across requests (B1),
 * nor read the boot container's under Octane, where each request runs in a
 * clone of it (#69).
 *
 * @api
 */
final class GateBefore
{
    /**
     * @param  array<mixed>  $arguments
     */
    public function __invoke(?Authenticatable $user, string $ability, array $arguments = []): ?bool
    {
        if ($user === null) {
            return null;
        }

        $actors = Container::getInstance()->make(ActorResolverContract::class);
        $context = $actors->current();

        $resolver = Container::getInstance()->make(EffectivePermissionResolver::class);

        // Design §3.3: bound context user must be the Gate user, else abstain.
        $boundUser = $context->user;

        if ($boundUser !== null && ! $resolver->isSamePrincipal($boundUser, $user)) {
            return null;
        }

        if ($context->isApiActor()) {
            return null;
        }

        $gate = Container::getInstance()->make(Gate::class);
        $policySubject = $arguments[0] ?? null;

        if ((is_object($policySubject) || is_string($policySubject)) && $gate->getPolicyFor($policySubject) !== null) {
            return null;
        }

        if ($resolver->isSuperAdmin($user)) {
            return true;
        }

        $vocabulary = Container::getInstance()->make(PermissionVocabularyContract::class);

        if ($arguments === [] && $vocabulary->isPermission($ability) && $resolver->hasPermission($user, $ability)) {
            return true;
        }

        return null;
    }
}

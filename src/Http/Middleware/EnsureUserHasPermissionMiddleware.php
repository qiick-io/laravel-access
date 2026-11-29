<?php

declare(strict_types=1);

namespace Qiick\Access\Http\Middleware;

use Closure;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\ApiActorScopeCheckContract;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Qiick\Access\EffectivePermissionResolver;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware `permission:<PermissionEnum value>[,<value>...]` (design
 * §6): every listed permission is required. Products register the alias.
 *
 * A web actor needs the permission from the resolver (super-admin included),
 * and only when the request's guard is listed in `access.web_guards` and its
 * user is the bound actor's user, if one is bound. A user authenticated by any
 * other guard (a token guard missing from `access.api_guards`) is denied, so
 * it never reaches the web super-admin grant.
 * An API actor needs both the credential's scopes (ApiActorScopeCheckContract) and the
 * owner ceiling, read fresh (EffectivePermissionResolver::isWithinOwnerCeiling):
 * the owner's assigned permissions, or the vocabulary for a super-admin owner,
 * never the super-admin Gate bypass. With no ApiActorScopeCheckContract bound, API actors
 * are denied. Denials use the product's AuthorizationResponderContract body.
 *
 * Not a singleton: the resolver and actor resolver are scoped per request.
 *
 * @api
 */
final class EnsureUserHasPermissionMiddleware
{
    public function __construct(
        private readonly ActorResolverContract $actors,
        private readonly EffectivePermissionResolver $permissions,
        private readonly AuthorizationResponderContract $responder,
        private readonly Container $container,
        private readonly ConfigRepository $config,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     *
     * @throws InvalidArgumentException when the route names no permission
     */
    public function handle(Request $request, Closure $next, string ...$permissions): Response
    {
        if ($permissions === []) {
            throw new InvalidArgumentException('The permission: middleware needs at least one permission name (permission:<value>[,<value>...]).');
        }

        foreach ($permissions as $permission) {
            $forbiddenResponse = $this->forbiddenResponse($request, $permission);

            if ($forbiddenResponse !== null) {
                return $forbiddenResponse;
            }
        }

        return $next($request);
    }

    /**
     * The product's forbidden response when the request's actor lacks the
     * permission, null when it is granted. Shared with AuthorizesWithPermissionTrait.
     */
    public function forbiddenResponse(Request $request, string $permission): ?Response
    {
        if ($this->isGranted($request, $permission)) {
            return null;
        }

        return $this->responder->forbidden($request, $permission);
    }

    private function isGranted(Request $request, string $permission): bool
    {
        $actor = $this->actors->current();

        if (! $actor->isApiActor()) {
            $user = $request->user();

            return $user !== null
                && $this->isWebGuard()
                && ($actor->user === null || $this->permissions->isSamePrincipal($actor->user, $user))
                && $this->permissions->hasPermission($user, $permission);
        }

        if ($actor->user === null || ! $this->container->bound(ApiActorScopeCheckContract::class)) {
            return false;
        }

        $scopeCheck = $this->container->make(ApiActorScopeCheckContract::class);

        return $scopeCheck->allows($actor, $permission)
            && $this->permissions->isWithinOwnerCeiling($actor->user, $permission, true);
    }

    /**
     * Reads the default guard (`auth.defaults.guard`), which is the guard that
     * authenticated `$request->user()` as long as authentication goes through
     * `auth:` middleware or `Auth::shouldUse()`. A product that replaces the
     * request's user resolver must keep that default guard in step.
     */
    private function isWebGuard(): bool
    {
        $webGuards = $this->config->get('access.web_guards', []);

        return is_array($webGuards)
            && in_array($this->config->get('auth.defaults.guard'), $webGuards, true);
    }
}

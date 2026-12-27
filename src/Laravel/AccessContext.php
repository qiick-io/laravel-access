<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Data\ActorContextData;

/**
 * Request-scoped (and job-scoped) store for the verified actor.
 * Bound as a scoped container instance so Laravel flushes it per request,
 * per job and per test. Static enter/current/clear delegate
 * to that instance for the product call site.
 *
 * Nested job frames (sync dispatch inside a request, or CarriesActorContext)
 * push the previous actor and pop it when the frame ends so a job never
 * wipes the caller's actor.
 *
 * @api
 */
final class AccessContext
{
    private ?ActorContextData $current = null;

    /**
     * Previous actors saved around nested job / middleware frames.
     *
     * @var list<?ActorContextData>
     */
    private array $nestingStack = [];

    public function get(): ?ActorContextData
    {
        return $this->current;
    }

    public function set(?ActorContextData $context): void
    {
        $this->current = $context;
    }

    public function push(ActorContextData $context): void
    {
        $this->nestingStack[] = $this->current;
        $this->current = $context;
    }

    public function pop(): void
    {
        if ($this->nestingStack === []) {
            $this->current = null;

            return;
        }

        $this->current = array_pop($this->nestingStack);
    }

    /**
     * Start a job frame. Async workers replace the store; sync jobs nest so
     * the surrounding request actor is restored by endJob().
     */
    public function beginJob(?ActorContextData $context, bool $isAsyncConnection): void
    {
        if ($isAsyncConnection) {
            $this->nestingStack = [];
            $this->current = $context;

            return;
        }

        $this->nestingStack[] = $this->current;

        if ($context !== null) {
            $this->current = $context;
        }
    }

    /**
     * End a job frame started by beginJob().
     * Sync with no open frame is a no-op so clear()+enter() is not wiped.
     */
    public function endJob(bool $isAsyncConnection): void
    {
        if ($isAsyncConnection) {
            $this->nestingStack = [];
            $this->current = null;
        } elseif ($this->nestingStack !== []) {
            $this->current = array_pop($this->nestingStack);
        }
    }

    /** Products call this after a credential verifies. */
    public static function enter(ActorContextData $context): void
    {
        self::store()->set($context);
    }

    public static function current(): ?ActorContextData
    {
        return self::store()->get();
    }

    /**
     * The API actor a dispatched job must keep: the one entered here, or the
     * one the resolver reports from the default guard alone. The bound actor
     * comes first, so a product resolver can never drop its limit.
     *
     * @internal
     */
    public static function currentApiActor(): ?ActorContextData
    {
        $context = self::current();

        if ($context === null || ! $context->isApiActor()) {
            $context = app(ActorResolverContract::class)->current();
        }

        return $context->isApiActor() ? $context : null;
    }

    public static function clear(): void
    {
        $store = self::store();
        $store->current = null;
        $store->nestingStack = [];
    }

    private static function store(): self
    {
        return app(self::class);
    }
}

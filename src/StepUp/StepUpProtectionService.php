<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpConfirmationData;
use Qiick\Access\Enums\StepUpMethodEnum;
use Qiick\Access\Enums\StepUpRequirementEnum;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Call from protected routes after the product's authentication and before sensitive execution.
 *
 * @api
 */
final class StepUpProtectionService
{
    /** @internal Resolve the service from the container. */
    public function __construct(
        private readonly StepUpProductContract $product,
        private readonly StepUpSessionService $sessions,
        private readonly StepUpStoreService $store,
        private readonly StepUpMethodPolicy $policy,
    ) {}

    /** @throws HttpException for a caller who cannot use the browser flow */
    public function hasRecentConfirmation(Request $request): bool
    {
        $session = $this->sessions->resolve($request);

        if ($session === null) {
            $this->product->audit($request, 'protected.caller_denied', null);

            throw new HttpException(403);
        }

        return $this->store->write($session->userId, function (StepUpStateService $state) use ($request, $session): bool {
            $action = $this->product->action($request, $session->user, null);

            if ($action === null || $action->needsProof()) {
                return false;
            }
            $confirmation = $state->get($session->prefix.'recent');

            return $confirmation instanceof StepUpConfirmationData && $this->permits($request, $session->user, $action, $confirmation);
        });
    }

    /**
     * Resolve the live action and consume its proof in the same default-connection transaction
     * as the exact product mutation or durable enqueue. A thrown failure rolls back both.
     *
     * @template TResult
     *
     * @param  Closure(StepUpConfirmationData): TResult  $mutation
     * @return TResult
     *
     * @throws HttpException when the caller or proof fails the current route policy
     */
    public function consume(Request $request, #[\SensitiveParameter] string $proof, Closure $mutation): mixed
    {
        $session = $this->sessions->resolve($request);

        if ($session === null) {
            $this->product->audit($request, 'protected.caller_denied', null);

            throw new HttpException(403);
        }

        $outcome = $this->store->write($session->userId, function (StepUpStateService $state) use ($request, $session, $proof, $mutation): array {
            $key = $session->prefix.'proof:'.hash('sha256', $proof);
            $confirmation = $state->get($key);
            $action = $this->product->action($request, $session->user, null);

            if (! $confirmation instanceof StepUpConfirmationData || $action === null || ! $action->needsProof()
                || ! $confirmation->action->matches($action) || ! $this->permits($request, $session->user, $action, $confirmation)) {
                return ['denied' => $confirmation instanceof StepUpConfirmationData ? $confirmation->method : null];
            }

            $state->take($key);

            return ['result' => $mutation($confirmation)];
        });

        if (array_key_exists('denied', $outcome)) {
            $this->product->audit($request, 'protected.proof_denied', $outcome['denied']);

            throw new HttpException(423);
        }

        return $outcome['result'];
    }

    private function permits(Request $request, Authenticatable $user, StepUpActionData $action, StepUpConfirmationData $confirmation): bool
    {
        $factors = $this->product->factors($request, $user);
        $age = now()->getTimestamp() - $confirmation->verifiedAt;

        if ($age < 0 || $age >= min(StepUpService::FRESHNESS, $action->freshness) || $confirmation->version !== $factors->credentialVersion
            || $factors->isRecoveredSession) {
            return false;
        }

        if ($confirmation->method === StepUpMethodEnum::RecoveryCode) {
            return $action->requirement === StepUpRequirementEnum::ReplacePasskey && $factors->passkeyIds !== [];
        }

        if ($confirmation->method === StepUpMethodEnum::IdentityProvider) {
            return $confirmation->identity !== null
                && $this->policy->allowsIdentity($action->requirement, $factors, $confirmation->identity)
                && $this->product->acceptsIdentityAssurance($action, $confirmation->identity);
        }

        return in_array($confirmation->method, $this->policy->methods($action->requirement, $factors), true);
    }
}

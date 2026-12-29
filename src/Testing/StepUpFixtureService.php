<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use LogicException;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpConfirmationData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Enums\StepUpMethodEnum;
use Qiick\Access\StepUp\StepUpMethodPolicy;
use Qiick\Access\StepUp\StepUpService;
use Qiick\Access\StepUp\StepUpSessionService;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;

/**
 * Supplies stored step-up state for tests of product behavior after authentication.
 *
 * @api
 */
final readonly class StepUpFixtureService
{
    use RefusesProductionUseTrait;

    /** @internal Resolve the service from the container. */
    public function __construct(private StepUpStoreService $stateStore, private StepUpMethodPolicy $methodPolicy)
    {
        self::ensureUnitTestRun();
    }

    /** Seed the durable failure budget of one authenticator under the normal account lock. */
    public function seedAuthenticatorFailures(string $userId, StepUpMethodEnum $method, int $failures, ?string $credentialId = null): void
    {
        if ($failures < 0) {
            throw new LogicException('An authenticator failure count cannot be negative.');
        }

        $key = self::authenticatorKey($method, $credentialId);
        $this->store()->write($userId, static fn (StepUpStateService $state) => $state->put($key, $failures));
    }

    /** Null identifies a budget with no stored failures, including one cleared by sign-in. */
    public function authenticatorFailures(string $userId, StepUpMethodEnum $method, ?string $credentialId = null): ?int
    {
        $key = self::authenticatorKey($method, $credentialId);

        return $this->store()->read($userId, static function (StepUpStateService $state) use ($key): ?int {
            $failures = $state->get($key);

            return is_int($failures) ? $failures : null;
        });
    }

    /**
     * Set up confirmation for an action resolved by the product. The proof is
     * returned for single-use actions; reusable confirmation returns null.
     * The browser flow remains responsible for testing authenticator evidence.
     */
    public function seedConfirmation(string $userId, string $sessionId, StepUpActionData $action, StepUpFactorsData $factors): ?string
    {
        $store = $this->store();
        $methods = $this->methodPolicy->methods($action->requirement, $factors);
        $method = array_find($methods, static fn (StepUpMethodEnum $method): bool => $method !== StepUpMethodEnum::IdentityProvider);

        if ($method === null) {
            throw new LogicException('A confirmation fixture requires an eligible local method.');
        }

        $prefix = StepUpSessionService::prefix($sessionId);

        return $store->write($userId, static function (StepUpStateService $state) use ($prefix, $action, $method, $factors): ?string {
            if ($state->get($prefix.'terminated') === true) {
                throw new LogicException('A terminated session cannot receive confirmation.');
            }

            $verifiedAt = now()->getTimestamp();
            $confirmation = new StepUpConfirmationData($method, $factors->credentialVersion, $verifiedAt, $action);

            if ($action->needsProof()) {
                $proof = bin2hex(random_bytes(32));
                $state->put($prefix.'proof:'.hash('sha256', $proof), $confirmation, $verifiedAt + min(StepUpService::FRESHNESS, $action->freshness));

                return $proof;
            }

            $state->put($prefix.'recent', $confirmation, $verifiedAt + StepUpService::FRESHNESS);

            return null;
        });
    }

    /** Inspect whether a stored reusable confirmation survived a product operation. */
    public function hasRecentConfirmation(string $userId, string $sessionId): bool
    {
        $key = StepUpSessionService::prefix($sessionId).'recent';

        return $this->store()->read($userId, static fn (StepUpStateService $state): bool => $state->get($key) instanceof StepUpConfirmationData);
    }

    /** Inspect the session invalidation marker during its lifetime. */
    public function isSessionTerminated(string $userId, string $sessionId): bool
    {
        $key = StepUpSessionService::prefix($sessionId).'terminated';

        return $this->store()->read($userId, static fn (StepUpStateService $state): bool => $state->get($key) === true);
    }

    private static function authenticatorKey(StepUpMethodEnum $method, ?string $credentialId): string
    {
        if ($method === StepUpMethodEnum::PasswordAndTotp) {
            throw new LogicException('Use Password or Totp for their separate failure counters.');
        }

        return StepUpStateService::factorKey($method, $credentialId);
    }

    private function store(): StepUpStoreService
    {
        self::ensureUnitTestRun();

        return $this->stateStore;
    }
}

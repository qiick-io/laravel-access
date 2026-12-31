<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Closure;
use Illuminate\Http\Request;
use Qiick\Access\Contracts\StepUpFactorRecoveryContract;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpConfirmationData;
use Qiick\Access\Data\StepUpResponseData;
use Qiick\Access\Data\StepUpSessionData;
use Qiick\Access\Enums\StepUpMethodEnum;
use Symfony\Component\HttpFoundation\Response;

/**
 * Issues and consumes factor replacement assurance under the same account lock.
 *
 * @internal
 */
final readonly class StepUpFactorRecoveryService
{
    private const string PROOF_PREFIX = 'factor-recovery-';

    public function __construct(
        private StepUpFactorRecoveryContract $product,
        private StepUpStoreService $store,
        private StepUpRateLimitService $rateLimit,
    ) {}

    /**
     * @param  Closure(StepUpStateService): StepUpResponseData  $failure  counts a wrong code toward the session and authenticator limits
     * @param  Closure(StepUpStateService): ?StepUpResponseData  $locked  refuses a recovery-code authenticator at its failure ceiling
     */
    public function confirm(Request $request, StepUpSessionData $session, string $context, #[\SensitiveParameter] string $code, Closure $failure, Closure $locked): StepUpResponseData
    {
        if (! $this->rateLimit->allows($request, $session->userId, isVerify: true)) {
            return new StepUpResponseData(429, []);
        }

        return $this->store->write($session->userId, function (StepUpStateService $state) use ($session, $request, $context, $code, $failure, $locked): StepUpResponseData {
            $action = $this->product->action($request, $session->user, $context);

            if ($state->get($session->prefix.'terminated') === true || $action === null
                || $this->product->factorRecovery($request, $session->user, $action)?->canConfirm !== true) {
                return new StepUpResponseData(403, []);
            }

            $lockedResult = $locked($state);

            if ($lockedResult !== null) {
                return $lockedResult;
            }

            if (! $this->product->consumeRecoveryCode($session->user, $code)) {
                $result = $failure($state);

                // The endpoint keeps its empty 422 body; only the terminating response differs.
                return $result->isSessionTerminated ? $result : new StepUpResponseData(422, []);
            }

            $state->take(StepUpStateService::factorKey(StepUpMethodEnum::RecoveryCode));
            $proof = self::PROOF_PREFIX.bin2hex(random_bytes(32));
            $verifiedAt = now()->getTimestamp();
            $expires = $verifiedAt + StepUpService::FRESHNESS;
            $state->put($session->prefix.'proof:'.hash('sha256', $proof), new StepUpConfirmationData(
                StepUpMethodEnum::RecoveryCode,
                $this->product->factors($request, $session->user)->credentialVersion,
                $verifiedAt,
                $action,
            ), $expires);
            $this->product->audit($request, 'recovery.verified', StepUpMethodEnum::RecoveryCode);

            return new StepUpResponseData(200, ['proof' => $proof, 'method' => StepUpMethodEnum::RecoveryCode->value, 'expires_at' => $expires]);
        });
    }

    /** @param Closure(StepUpConfirmationData): Response $mutation */
    public function consume(Request $request, StepUpSessionData $session, StepUpActionData $action, Closure $mutation): ?Response
    {
        return $this->store->write($session->userId, function (StepUpStateService $state) use ($session, $request, $action, $mutation): ?Response {
            abort_if($state->get($session->prefix.'terminated') === true, 403);
            $user = $session->user;
            $liveAction = $this->product->action($request, $user, null);
            $policy = $liveAction !== null && $liveAction->matches($action) ? $this->product->factorRecovery($request, $user, $action) : null;

            if ($policy === null) {
                return null;
            }

            $version = $this->product->factors($request, $user)->credentialVersion;
            $proof = $request->header('X-Step-Up-Proof');
            $receipt = $policy->receipt;
            $continuationKey = $session->prefix.'factor-replacement:'.$action->purpose;
            $continuation = $state->get($continuationKey);

            if (is_string($proof) && str_starts_with($proof, self::PROOF_PREFIX)) {
                $key = $session->prefix.'proof:'.hash('sha256', $proof);
                $confirmation = $state->get($key);

                if (! $confirmation instanceof StepUpConfirmationData || $confirmation->method !== StepUpMethodEnum::RecoveryCode
                    || ! $confirmation->action->matches($action) || $confirmation->version !== $version || ! $policy->canConfirm) {
                    return null;
                }
                $verifiedAt = $confirmation->verifiedAt;
            } elseif (is_array($continuation) && ($continuation['version'] ?? null) === $version && is_int($continuation['verified_at'] ?? null)) {
                $key = $continuationKey;
                $verifiedAt = $continuation['verified_at'];
            } elseif ($policy->canConfirm && $receipt !== null && (string) $receipt->userId === $session->userId && $receipt->credentialVersion === $version) {
                $key = 'factor-recovery-used:'.hash('sha256', $receipt->id);

                if ($state->get($key) === true) {
                    return null;
                }
                $verifiedAt = $receipt->verifiedAt;
            } else {
                return null;
            }

            $age = now()->getTimestamp() - $verifiedAt;

            if ($age < 0 || $age >= min(StepUpService::FRESHNESS, $action->freshness)) {
                return null;
            }

            if ($policy->isPreflight) {
                return response()->noContent()->header('Cache-Control', 'no-store');
            }

            // A consumed receipt must remain spent even on a route with longer freshness.
            $expires = $verifiedAt + StepUpService::FRESHNESS;
            $state->put($key, true, $expires);
            $result = $mutation(new StepUpConfirmationData(StepUpMethodEnum::RecoveryCode, $version, $verifiedAt, $action));

            if ($policy->replacementPurpose !== null && ($result->isSuccessful() || $result->isRedirection())) {
                $updatedVersion = $this->product->factors($request, $user)->credentialVersion;

                if ($updatedVersion !== $version) {
                    $state->put($session->prefix.'factor-replacement:'.$policy->replacementPurpose, [
                        'version' => $updatedVersion,
                        'verified_at' => $verifiedAt,
                    ], $expires);
                }
            }
            $this->product->audit($request, 'recovery.factor_action', StepUpMethodEnum::RecoveryCode);

            return $result;
        });
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\DatabaseManager;
use Illuminate\Http\Request;
use Illuminate\Session\Store;
use LogicException;
use Qiick\Access\Contracts\StepUpFactorRecoveryContract;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpAttemptData;
use Qiick\Access\Data\StepUpConfirmationData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpResponseData;
use Qiick\Access\Data\StepUpSessionData;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Symfony\Component\HttpFoundation\Response;

/**
 * Orchestrates the same attempt and verifier for local POSTs and the linked IdP callback.
 *
 * @api
 */
final class StepUpService
{
    public const int FRESHNESS = 300;

    public const string CALLBACK_PROOF = 'access.step_up.callback_proof';

    private const int PASSKEY_LIFETIME = 120;

    private const int SESSION_FAILURE_LIMIT = 5;

    private const int AUTHENTICATOR_FAILURE_LIMIT = 100;

    /** @internal Resolve the service from the container. */
    public function __construct(
        private readonly StepUpProductContract $product,
        private readonly StepUpStoreService $store,
        private readonly StepUpSessionService $sessions,
        private readonly StepUpMethodPolicy $policy,
        private readonly StepUpCredentialService $credentials,
        private readonly StepUpRateLimitService $rateLimit,
        private readonly DatabaseManager $database,
    ) {}

    public function begin(Request $request): StepUpResponseData
    {
        $session = $this->sessions->resolve($request);

        if ($session === null) {
            return $this->reject($request, 'begin.caller_denied', 403);
        }

        if (! $this->rateLimit->allows($request, $session->userId, false)) {
            return $this->reject($request, 'begin.throttled', 429);
        }
        $reference = $this->input($request, 'context');
        $action = $this->product->action($request, $session->user, $reference);

        if ($action === null) {
            return $this->reject($request, 'begin.context_denied', 403);
        }
        $factors = $this->product->factors($request, $session->user);
        $methods = $this->policy->methods($action->requirement, $factors);

        if ($this->body($request, 'can_use_passkey') === false) {
            $methods = array_filter($methods, static fn (Method $method): bool => $method !== Method::Passkey);
        }

        $selection = $this->input($request, 'method');
        $method = $selection === null ? null : Method::tryFrom($selection);

        if ($methods === [] || ($request->has('method') && ! in_array($method, $methods, true))) {
            return $this->reject($request, 'begin.method_unavailable', 403, $method);
        }

        $hasConfirmedName = $this->hasConfirmedName($request, $action);

        if ($method === Method::IdentityProvider && ! $hasConfirmedName) {
            return $this->reject($request, 'begin.validation_failed', 422, $method);
        }

        return $this->store->write($session->userId, function (StepUpStateService $state) use ($request, $session, $action, $reference, $factors, $methods, $method, $hasConfirmedName): StepUpResponseData {
            if ($state->get($session->prefix.'terminated') === true) {
                return $this->reject($request, 'begin.caller_denied', 403);
            }
            $passkeys = array_values(array_filter($factors->passkeyIds, fn (string $id): bool => $this->failures($state, StepUpStateService::factorKey(Method::Passkey, $id)) < self::AUTHENTICATOR_FAILURE_LIMIT));
            $methods = array_filter($methods, fn (Method $option): bool => $option === Method::Passkey
                ? $passkeys !== []
                : $this->canVerifyAuthenticator($state, $option));

            if ($methods === [] || ($method !== null && ! in_array($method, $methods, true))) {
                return $this->reject($request, 'begin.authenticator_locked', 429, $method);
            }

            $body = ['methods' => array_column($methods, 'value')];

            if ($method !== null) {
                $body += $this->createAttempt($state, $session, $action, $reference, $factors, $method, $hasConfirmedName, $passkeys);
            }
            $this->product->audit($request, 'begin.succeeded', $method);

            return new StepUpResponseData(200, $body);
        });
    }

    public function verify(Request $request, bool $isCallback = false): StepUpResponseData
    {
        $session = $this->sessions->resolve($request);

        if ($session === null) {
            return $this->rejectUnboundVerification($request, $isCallback, null, isCallerDenied: true);
        }

        // CSRF protects the POST. A cross-site page can open the callback, so a limit there could lock the user out.
        if (! $isCallback && ! $this->rateLimit->allowsVerifySubmission($session->userId)) {
            return $this->reject($request, 'verify.throttled', 429);
        }

        $token = $isCallback ? $request->query('state') : $this->input($request, 'attempt');

        if (! is_string($token) || preg_match('/\A[0-9a-f]{64}\z/D', $token) !== 1) {
            return $this->rejectUnboundVerification($request, $isCallback, $session->userId);
        }

        $key = $session->prefix.'attempt:'.hash('sha256', $token);
        $find = function (StepUpStateService $state) use ($request, $session, $key, $isCallback): StepUpAttemptData|StepUpResponseData {
            if ($state->get($session->prefix.'terminated') === true) {
                return $this->rejectUnboundVerification($request, $isCallback, $session->userId, isCallerDenied: true);
            }
            $candidate = $state->get($key);

            // Only the owning browser and the expected verification channel may claim state.
            return $candidate instanceof StepUpAttemptData && $isCallback === ($candidate->method === Method::IdentityProvider)
                ? $candidate
                : $this->rejectUnboundVerification($request, $isCallback, $session->userId);
        };
        // Refuse a request without a live attempt before it can lock the account's row.
        $attempt = $this->store->read($session->userId, $find);

        if ($attempt instanceof StepUpResponseData) {
            return $attempt;
        }

        // Look again under the lock: a concurrent request may have claimed the attempt.
        $attempt = $this->store->write($session->userId, function (StepUpStateService $state) use ($request, $session, $key, $find): StepUpAttemptData|StepUpResponseData {
            $candidate = $find($state);

            if ($candidate instanceof StepUpResponseData) {
                return $candidate;
            }

            if (! $this->rateLimit->allows($request, $session->userId, true)) {
                return $this->reject($request, 'verify.throttled', 429);
            }
            $state->take($key);

            return $candidate;
        });

        if ($attempt instanceof StepUpResponseData) {
            return $attempt;
        }

        $result = $this->store->write($session->userId, function (StepUpStateService $state) use ($request, $session, $attempt, $isCallback): StepUpResponseData {
            if ($state->get($session->prefix.'terminated') === true) {
                return $this->reject($request, 'verify.caller_denied', 403);
            }

            return $this->verifyAttempt($request, $state, $session, $attempt, $isCallback);
        });

        if ($result->isSessionTerminated) {
            $this->endTerminatedSession($request, $session, $attempt->method);
        } elseif ($result->status === 200) {
            if (isset($result->body['proof'])) {
                if ($isCallback) {
                    $session->session->flash(self::CALLBACK_PROOF, $result->body['proof']);
                }
            } elseif ($session->session instanceof Store) {
                $session->session->passwordConfirmed();
            }
        }

        return $result;
    }

    /** Use the same durable TOTP claim in Fortify sign-in before establishing the session. */
    public function verifySignInTotp(Request $request, Authenticatable $user, #[\SensitiveParameter] string $code): bool
    {
        $factors = $this->product->factors($request, $user);

        $identifier = $user->getAuthIdentifier();

        return $factors->hasTotp && (is_string($identifier) || is_int($identifier)) && $this->store->write((string) $identifier,
            function (StepUpStateService $state) use ($request, $user, $factors, $code): bool {
                $result = $this->credentials->totp($state, $user, $factors, $code);

                if ($result === false) {
                    $this->product->audit($request, 'sign_in.otp_replay', Method::Totp);
                }

                return $result === true;
            });
    }

    /** A full authentication with this factor, or its verified recovery, clears the account ceiling. */
    public function resetAuthenticator(string $userId, Method $method, ?string $credentialId = null): void
    {
        $this->store->write($userId, function (StepUpStateService $state) use ($method, $credentialId): void {
            foreach ($this->authenticators($method) as $authenticator) {
                $state->take(StepUpStateService::factorKey($authenticator, $credentialId));
            }
        });
    }

    /** Run on session revocation and on both sides of impersonation, before rotating the session ID. */
    public function invalidateSession(string $userId, string $sessionId): void
    {
        $this->store->write($userId, fn (StepUpStateService $state) => $this->invalidateSessionState($state, StepUpSessionService::prefix($sessionId)));
    }

    /**
     * Serialize session revocation with proof operations. Call before locking
     * browser session rows in the same default-connection transaction.
     *
     * @throws LogicException when the caller has no open transaction on that connection
     */
    public function lockAccountState(string $userId): void
    {
        if ($this->database->connection()->transactionLevel() === 0) {
            throw new LogicException('The step-up account state lock requires an open transaction.');
        }

        $this->store->write($userId, static fn (): null => null);
    }

    /**
     * Confirm a recovery code for one server-resolved factor replacement in
     * the opted-in browser session. A successful response contains single-use proof.
     */
    public function confirmFactorRecovery(Request $request, string $context, #[\SensitiveParameter] string $code): StepUpResponseData
    {
        $session = $this->product instanceof StepUpFactorRecoveryContract ? $this->sessions->resolve($request) : null;

        if ($session === null) {
            return new StepUpResponseData(403, []);
        }

        // A wrong recovery code counts toward the same session and authenticator limits as verify().
        $result = (new StepUpFactorRecoveryService($this->product, $this->store, $this->rateLimit))->confirm(
            $request,
            $session,
            $context,
            $code,
            fn (StepUpStateService $state): StepUpResponseData => $this->failure($request, $state, $session, Method::RecoveryCode, 'recovery.invalid_code', StepUpStateService::factorKey(Method::RecoveryCode)),
            fn (StepUpStateService $state): ?StepUpResponseData => $this->canVerifyAuthenticator($state, Method::RecoveryCode)
                ? null
                : $this->reject($request, 'verify.authenticator_locked', 429, Method::RecoveryCode),
        );

        if ($result->isSessionTerminated) {
            $this->endTerminatedSession($request, $session, Method::RecoveryCode);
        }

        return $result;
    }

    /**
     * Run the live factor replacement and consume proof atomically. Returns
     * null when recovery does not apply and denies a terminated browser session.
     *
     * @param  \Closure(StepUpConfirmationData): Response  $mutation
     */
    public function consumeFactorRecovery(Request $request, StepUpActionData $action, \Closure $mutation): ?Response
    {
        $session = $this->product instanceof StepUpFactorRecoveryContract ? $this->sessions->resolve($request) : null;

        return $session === null
            ? null
            : (new StepUpFactorRecoveryService($this->product, $this->store, $this->rateLimit))->consume($request, $session, $action, $mutation);
    }

    private function endTerminatedSession(Request $request, StepUpSessionData $session, Method $method): void
    {
        $this->product->audit($request, 'verify.session_terminated', $method);
        $session->guard->logout();
        $session->session->invalidate();
        $session->session->regenerateToken();
        $this->product->notifySessionTerminated($session->user);
    }

    private function invalidateSessionState(StepUpStateService $state, string $prefix): void
    {
        $state->forgetSession($prefix);
        $state->put($prefix.'terminated', true, now()->getTimestamp() + self::FRESHNESS);
    }

    /**
     * @param  list<string>  $passkeys
     * @return array<string, mixed>
     */
    private function createAttempt(StepUpStateService $state, StepUpSessionData $session, StepUpActionData $action, ?string $reference, StepUpFactorsData $factors, Method $method, bool $hasConfirmedName, array $passkeys): array
    {
        $token = bin2hex(random_bytes(32));
        $now = now()->getTimestamp();
        $seconds = $method === Method::Passkey ? self::PASSKEY_LIFETIME : self::FRESHNESS;
        $body = ['attempt' => $token, 'expires_in' => $seconds];
        $options = [];
        $identity = null;

        if ($method === Method::Passkey) {
            $options = $this->product->passkeyOptions($session->user);
            $options['userVerification'] = 'required';
            $options['timeout'] = self::PASSKEY_LIFETIME * 1000;
            $options['allowCredentials'] = array_map(static fn (string $id): array => ['type' => 'public-key', 'id' => $id], $passkeys);
            $body['public_key'] = $options;
        }

        if ($method === Method::IdentityProvider && $factors->issuer !== null && $factors->subject !== null) {
            $verifier = bin2hex(random_bytes(32));
            $nonce = bin2hex(random_bytes(32));
            $redirectUri = route('access.step-up.callback');
            $identity = ['issuer' => $factors->issuer, 'subject' => $factors->subject, 'nonce' => $nonce, 'verifier' => $verifier, 'redirect_uri' => $redirectUri];
            $body['redirect'] = $this->product->identityProviderUrl($factors->issuer, $redirectUri, [
                'prompt' => 'login',
                'max_age' => 0,
                'state' => $token,
                'nonce' => $nonce,
                'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
                'code_challenge_method' => 'S256',
            ]);
        }

        $state->put($session->prefix.'attempt:'.hash('sha256', $token), new StepUpAttemptData($method, $reference, $action, $factors->credentialVersion, $now, $options, $identity, $hasConfirmedName), $now + $seconds);

        return $body;
    }

    private function verifyAttempt(Request $request, StepUpStateService $state, StepUpSessionData $session, StepUpAttemptData $attempt, bool $isCallback): StepUpResponseData
    {
        $method = $attempt->method;
        $action = $this->product->action($request, $session->user, $attempt->reference);
        $factors = $this->product->factors($request, $session->user);
        $now = now()->getTimestamp();
        $lifetime = $method === Method::Passkey ? self::PASSKEY_LIFETIME : self::FRESHNESS;

        if ($action === null || ! $action->matches($attempt->action) || $attempt->version !== $factors->credentialVersion
            || $now < $attempt->startedAt || $now - $attempt->startedAt >= $lifetime
            || ! in_array($method, $this->policy->methods($action->requirement, $factors), true)) {
            return $this->failure($request, $state, $session, $method, 'verify.context_denied');
        }

        $assertion = $method === Method::Passkey ? $this->body($request, 'assertion') : null;
        $presentedId = is_array($assertion) ? ($assertion['id'] ?? null) : null;
        $passkeyId = is_string($presentedId) && in_array($presentedId, $factors->passkeyIds, true) ? $presentedId : null;

        if (! $this->canVerifyAuthenticator($state, $method, $passkeyId)) {
            return $this->reject($request, 'verify.authenticator_locked', 429, $method);
        }

        $hasConfirmedName = $isCallback ? $attempt->hasConfirmedName : $this->hasConfirmedName($request, $action);

        if (! $hasConfirmedName) {
            return $this->failure($request, $state, $session, $method, 'verify.validation_failed');
        }

        $backup = is_array($assertion)
            ? $this->credentials->passkey($session->user, $factors, $attempt, $assertion)
            : null;
        $providerCode = $isCallback ? $request->query('code') : null;
        $identity = $method === Method::IdentityProvider && is_string($providerCode) ? $this->credentials->identity($attempt, $providerCode) : null;
        $password = $this->input($request, 'password');
        $code = $this->input($request, 'code');
        $hasVerifiedPassword = ($method === Method::Password || $method === Method::PasswordAndTotp)
            && $password !== null && $this->product->verifiesPassword($session->user, $password);
        $totp = $code !== null && ($method === Method::Totp || ($method === Method::PasswordAndTotp && $hasVerifiedPassword))
            ? $this->credentials->totp($state, $session->user, $factors, $code)
            : null;
        $verified = match ($method) {
            Method::Passkey => $backup !== null,
            Method::Password => $hasVerifiedPassword,
            Method::Totp, Method::PasswordAndTotp => $totp === true,
            Method::RecoveryCode => $code !== null && $this->product->consumeRecoveryCode($session->user, $code),
            Method::IdentityProvider => $identity !== null && $this->policy->allowsIdentity($action->requirement, $factors, $identity),
        };

        if (! $verified) {
            $failedAuthenticator = $method === Method::PasswordAndTotp ? ($hasVerifiedPassword ? Method::Totp : Method::Password) : $method;

            if ($method === Method::PasswordAndTotp && $hasVerifiedPassword) {
                $state->take(StepUpStateService::factorKey(Method::Password));
            }

            return $this->failure($request, $state, $session, $method, $totp === false ? 'verify.otp_replay' : 'verify.validation_failed', StepUpStateService::factorKey($failedAuthenticator, $passkeyId));
        }

        foreach ($this->authenticators($method) as $authenticator) {
            $state->take(StepUpStateService::factorKey($authenticator, $passkeyId));
        }
        $verifiedAt = $identity === null ? now()->getTimestamp() : min(now()->getTimestamp(), $identity->authenticatedAt);
        $freshness = min(self::FRESHNESS, $action->freshness);

        if (now()->getTimestamp() - $verifiedAt >= $freshness) {
            return $this->failure($request, $state, $session, $method, 'verify.expired');
        }
        $confirmation = new StepUpConfirmationData($method, $factors->credentialVersion, $verifiedAt, $action, $identity);
        $body = ['method' => $method->value, 'expires_at' => $verifiedAt + $freshness];

        if ($action->needsProof()) {
            $body['proof'] = bin2hex(random_bytes(32));
            $state->put($session->prefix.'proof:'.hash('sha256', $body['proof']), $confirmation, $body['expires_at']);
        } else {
            $state->put($session->prefix.'recent', $confirmation, $verifiedAt + self::FRESHNESS);
        }
        $this->product->audit($request, 'verify.succeeded', $method, $backup[0] ?? null, $backup[1] ?? null);

        return new StepUpResponseData(200, $body, continuation: $action->continuation);
    }

    private function failure(Request $request, StepUpStateService $state, StepUpSessionData $session, Method $method, string $event, ?string $authenticatorKey = null): StepUpResponseData
    {
        $failureKey = $session->prefix.'failures';
        $failures = $this->failures($state, $failureKey) + 1;

        if ($authenticatorKey !== null) {
            $state->put($authenticatorKey, $this->failures($state, $authenticatorKey) + 1);
        }
        $this->product->audit($request, $event, $method);

        if ($failures >= self::SESSION_FAILURE_LIMIT) {
            $this->invalidateSessionState($state, $session->prefix);

            return new StepUpResponseData(401, ['code' => 'step_up_session_terminated'], isSessionTerminated: true);
        }
        $state->put($failureKey, $failures, now()->addMinutes(config()->integer('session.lifetime'))->getTimestamp());

        return new StepUpResponseData(422, ['code' => 'step_up_verification_failed']);
    }

    private function failures(StepUpStateService $state, string $key): int
    {
        $value = $state->get($key);

        return is_int($value) ? $value : 0;
    }

    /** @return list<Method> */
    private function authenticators(Method $method): array
    {
        return $method === Method::PasswordAndTotp ? [Method::Password, Method::Totp] : [$method];
    }

    private function canVerifyAuthenticator(StepUpStateService $state, Method $method, ?string $credentialId = null): bool
    {
        foreach ($this->authenticators($method) as $authenticator) {
            if ($this->failures($state, StepUpStateService::factorKey($authenticator, $credentialId)) >= self::AUTHENTICATOR_FAILURE_LIMIT) {
                return false;
            }
        }

        return true;
    }

    private function rejectUnboundVerification(Request $request, bool $isCallback, ?string $userId, bool $isCallerDenied = false): StepUpResponseData
    {
        if (! $isCallback || $this->rateLimit->allowsUnboundCallbackAudit($request, $userId)) {
            $this->product->audit($request, $isCallerDenied ? 'verify.caller_denied' : 'verify.replay_or_expiry', null);
        }

        return $isCallerDenied
            ? new StepUpResponseData(403, ['code' => 'step_up_verify_caller_denied'])
            : new StepUpResponseData(422, ['code' => 'step_up_verification_failed']);
    }

    private function reject(Request $request, string $event, int $status, ?Method $method = null): StepUpResponseData
    {
        $this->product->audit($request, $event, $method);

        return new StepUpResponseData($status, ['code' => 'step_up_'.str_replace('.', '_', $event)]);
    }

    private function input(Request $request, string $name): ?string
    {
        $value = $this->body($request, $name);

        return is_string($value) && strlen($value) <= 4096 ? $value : null;
    }

    private function hasConfirmedName(Request $request, StepUpActionData $action): bool
    {
        $name = $this->input($request, 'typed_name');

        return $action->typedName === null || ($name !== null && hash_equals($action->typedName, $name));
    }

    /**
     * The browser routes accept credentials in the POST body. OIDC has its own
     * callback query handler and never goes through this input path.
     */
    private function body(Request $request, string $name): mixed
    {
        $input = $request->isJson() ? $request->json() : $request->request;

        return $input->all()[$name] ?? null;
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
use Qiick\Access\Enums\StepUpMethodEnum;

/**
 * Product integration for server-owned intent, existing authenticators and security audit.
 *
 * @api
 */
interface StepUpProductContract
{
    /** Reject MCP, custom API authentication and impersonation using server-owned context. */
    public function allowsBrowserSession(Request $request): bool;

    /** Resolve permission, target, normalized draft and typed-name policy from the actual route or the server-held reference. */
    public function action(Request $request, Authenticatable $user, ?string $reference): ?StepUpActionData;

    public function factors(Request $request, Authenticatable $user): StepUpFactorsData;

    /** Reuse the product's Fortify credential validator for this exact user. */
    public function verifiesPassword(Authenticatable $user, #[\SensitiveParameter] string $password): bool;

    /** Validate through Fortify and return the exclusive end of the entire accepted skew window. */
    public function totpReplayUntil(Authenticatable $user, #[\SensitiveParameter] string $code): ?int;

    /** @return array<string, mixed> Laravel Passkeys request options for this user's credentials */
    public function passkeyOptions(Authenticatable $user): array;

    /**
     * Reuse Laravel Passkeys to validate challenge, signature, user presence, RP ID, origin and ownership.
     *
     * @param  array<array-key, mixed>  $assertion
     * @param  array<string, mixed>  $options
     */
    public function verifiesPasskey(Authenticatable $user, #[\SensitiveParameter] array $assertion, array $options): bool;

    /** Atomically consume the same saved code used by sign-in. Return false on replay. */
    public function consumeRecoveryCode(Authenticatable $user, #[\SensitiveParameter] string $code): bool;

    /**
     * Build the authorization URL for the linked issuer using exactly these authorization parameters.
     *
     * @param  array{prompt: string, max_age: int, state: string, nonce: string, code_challenge: string, code_challenge_method: string}  $parameters
     */
    public function identityProviderUrl(string $issuer, string $redirectUri, array $parameters): string;

    /** Exchange the response code with PKCE and validate the ID token with the existing OIDC client. */
    public function identityProviderClaims(string $issuer, string $redirectUri, #[\SensitiveParameter] string $code, #[\SensitiveParameter] string $verifier): ?StepUpIdentityData;

    /** Apply this action's configured acr/amr requirements to the validated provider claims. */
    public function acceptsIdentityAssurance(StepUpActionData $action, StepUpIdentityData $identity): bool;

    /** Use the request's actual actor and subject, including the staff actor on impersonation denials. */
    public function audit(Request $request, string $event, ?StepUpMethodEnum $method, ?bool $isBackupEligible = null, ?bool $isBackedUp = null): void;

    public function notifySessionTerminated(Authenticatable $user): void;
}

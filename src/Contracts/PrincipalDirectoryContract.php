<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Access\Enums\DeactivationReasonEnum;
use Qiick\Access\Principals\Principal;

/**
 * Creates, finds and deactivates principals. Products call it
 * from their own membership, service-account and offboarding flows; it never
 * reacts to product events itself.
 *
 * @api
 */
interface PrincipalDirectoryContract
{
    /**
     * The user's principal in an organisation (null: instance level).
     * Idempotent; reactivates a principal deactivated as `offboarded`, and
     * returns one deactivated for any other reason as it is (inactive).
     * Organisation ids are stored in lower case.
     *
     * The concrete implementation owns PHP's call-time default. Changing
     * the interface declaration alone does not affect any invocation.
     *
     * @throws \InvalidArgumentException when organisations are required and none is given
     * @throws \LogicException when the principal was erased (a GDPR tombstone)
     */
    public function forMember(Authenticatable $user, ?string $organisationId, bool $isProvisioning = false): Principal; // @pest-mutate-ignore:FalseToTrue

    /**
     * A service or agent principal, optionally owned by another principal.
     *
     * @param  array<string, mixed>  $metadata
     *
     * @throws \InvalidArgumentException on an unknown, membership or instance type,
     *                                   a missing required organisation, an owner
     *                                   that is inactive or in another organisation,
     *                                   or an owner chain that is cyclic or too deep
     */
    public function createService(
        string $type,
        ?string $organisationId,
        string $name,
        ?Principal $owner = null,
        ?Authenticatable $createdBy = null,
        array $metadata = [],
    ): Principal;

    /**
     * The singleton instance-level principal of a declared instance type. It
     * is returned even when deactivated: check isActive() before use.
     *
     * @throws \InvalidArgumentException when the type is not in access.principals.instance_types
     * @throws \LogicException when the stored singleton has a user (schema rule missing)
     */
    public function instance(string $type, string $name): Principal;

    /**
     * Write an irreversible membership tombstone in the product's soft-delete
     * transaction. Keeps the user link so restoring or rejoining cannot
     * reactivate the principal, and retains the original deactivation time.
     * Deactivates owned principals and dispatches PrincipalDeactivatedEvent after
     * commit so the product can revoke their credentials.
     *
     * @throws \InvalidArgumentException when the stored principal is not type `user`
     *
     * @api
     */
    public function markErased(Principal $principal): void;

    /**
     * Sets deactivated_at and the reason unless the principal is already
     * deactivated (an erased tombstone stays erased), deactivates every active
     * owned principal (one transaction), then dispatches PrincipalDeactivatedEvent
     * after the surrounding transaction commits.
     */
    public function deactivate(Principal $principal, DeactivationReasonEnum $reason): void;

    /**
     * Not deactivated, not expired, a `user` principal still has its user, and
     * every owner up the chain is active too. Never cached.
     */
    public function isActive(string $principalId): bool;

    /**
     * The principal followed by its owners up to the root, when isActive()
     * holds for it; null otherwise. Never cached.
     *
     * @return list<Principal>|null
     */
    public function activeOwnerChain(string $principalId): ?array;
}

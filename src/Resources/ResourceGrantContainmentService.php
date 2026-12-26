<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Enums\GrantEffectEnum;

/** Conservative subset proof over complete stored predicates and stable policy references.
 *
 * @api
 */
final readonly class ResourceGrantContainmentService
{
    /** @internal Resolve the service from the container. */
    public function __construct(
        private ResourceRegistryService $registry,
        private ResourceGrantTermsService $terms,
    ) {}

    /**
     * Call once per applicable live authority lane, while holding the grant
     * lock. This never treats a bundle's current members as a bundle grant.
     * Unproved scope, operator or future containment requires privileged review.
     */
    public function covers(ResourceGrantData $authority, ResourceGrantData $proposed): bool
    {
        if ($authority->effect !== GrantEffectEnum::Allow || $proposed->effect !== GrantEffectEnum::Allow
            || $authority->organisationId !== $proposed->organisationId || $authority->resourceType !== $proposed->resourceType
            || ($authority->scope->kind !== 'boundary' && $authority->scope != $proposed->scope)
            || ($authority->startsAt !== null && ($proposed->startsAt === null || $authority->startsAt > $proposed->startsAt))
            || ($authority->expiresAt !== null && ($proposed->expiresAt === null || $authority->expiresAt < $proposed->expiresAt))
            || $authority->bundleVersion !== $proposed->bundleVersion || $authority->actionKey !== $proposed->actionKey) {
            return false;
        }

        $resource = $this->registry->find($authority->resourceType);

        if ($resource === null) {
            return false;
        }

        $limits = $this->terms->encode($resource, $authority->constraints);
        $requested = $this->terms->encode($resource, $proposed->constraints);

        if ($limits['canonical'] === '{}' || $limits['canonical'] === $requested['canonical']) {
            return true;
        }

        $grantedTerms = $limits['terms'];
        $requestedTerms = $requested['terms'];

        // A single-axis case can prove a smaller allowlist or ordinal without
        // ever comparing an enumerated allowlist to an evolving ordinal.
        if (count(array_unique(array_column($grantedTerms, 'constraint_name'))) !== 1
            || count(array_unique(array_column($requestedTerms, 'constraint_name'))) !== 1
            || count(array_unique(array_column($grantedTerms, 'branch'))) !== 1
            || count(array_unique(array_column($requestedTerms, 'branch'))) !== 1
            || $grantedTerms[0]['constraint_name'] !== $requestedTerms[0]['constraint_name']
            || $grantedTerms[0]['operator'] !== $requestedTerms[0]['operator']) {
            return false;
        }

        if ($grantedTerms[0]['operator'] === 'equals') {
            foreach ($requestedTerms as $term) {
                if (! $this->containsOperand($grantedTerms, $term)) {
                    return false;
                }
            }

            return true;
        }

        $operator = $grantedTerms[0]['operator'];

        if (! in_array($operator, ['at_least', 'at_most'], true)) {
            return false;
        }

        // The encoder verified both ordinal operands against this registered
        // order. Equal bounds already matched the canonical envelope.
        $name = (string) $grantedTerms[0]['constraint_name'];
        $order = $resource->attributes[$name]->order;
        $given = array_search($grantedTerms[0]['value_text'], $order, true);
        $wanted = array_search($requestedTerms[0]['value_text'], $order, true);

        return $operator === 'at_most' ? $wanted < $given : $given < $wanted;
    }

    /**
     * @param  list<array<string, scalar|null>>  $granted
     * @param  array<string, scalar|null>  $requested
     */
    private function containsOperand(array $granted, array $requested): bool
    {
        unset($requested['position']);

        foreach ($granted as $term) {
            unset($term['position']);

            if ($term === $requested) {
                return true;
            }
        }

        return false;
    }
}

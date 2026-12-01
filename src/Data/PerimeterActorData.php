<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/** Principal and credential references obtained by the trusted product authentication adapter.
 *
 * @api
 */
final readonly class PerimeterActorData
{
    /**
     * @param  list<string>  $audiences  Server-verified audience membership names.
     * @param  list<string>  $ownerAudiences  Verified for this actor's current human root, independently from the actor's audiences.
     */
    public function __construct(
        public string $principalId,
        public ?string $organisationId,
        public string $guard,
        public ?string $ceilingPrincipalId = null,
        public bool $isCredential = false,
        public bool $isDelegated = false,
        public array $audiences = [],
        public ?ResourceCredentialWitnessData $localCredential = null,
        public array $ownerAudiences = [],
    ) {}
}

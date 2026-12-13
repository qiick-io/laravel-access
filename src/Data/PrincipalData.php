<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use DateTimeImmutable;
use DateTimeInterface;
use Qiick\Access\Principals\Principal;

/**
 * Principal lifecycle snapshot with public identity and source provenance.
 *
 * @api
 */
final readonly class PrincipalData
{
    public function __construct(
        public string $publicId,
        public string $kind,
        public ?string $organisationId,
        public ?string $ownerPrincipalId,
        public ?string $source,
        public ?string $sourceConnectionPublicId,
        public ?string $externalId,
        public ?DateTimeImmutable $createdAt,
        public ?DateTimeImmutable $expiresAt,
        public ?DateTimeImmutable $deactivatedAt,
    ) {}

    /**
     * Capture the lifecycle state before the enclosing transaction commits.
     *
     * @internal
     */
    public static function fromPrincipal(Principal $principal): self
    {
        return new self(
            publicId: $principal->id,
            kind: $principal->type,
            organisationId: $principal->organisation_id,
            ownerPrincipalId: $principal->owner_principal_id,
            source: $principal->source,
            sourceConnectionPublicId: $principal->source_connection_public_id,
            externalId: $principal->external_id,
            createdAt: self::immutableInstant($principal->created_at),
            expiresAt: self::immutableInstant($principal->expires_at),
            deactivatedAt: self::immutableInstant($principal->deactivated_at),
        );
    }

    private static function immutableInstant(?DateTimeInterface $instant): ?DateTimeImmutable
    {
        return $instant === null ? null : DateTimeImmutable::createFromInterface($instant);
    }
}

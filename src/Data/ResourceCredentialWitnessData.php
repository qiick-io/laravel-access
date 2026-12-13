<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use InvalidArgumentException;

/** Rechecks a verified local credential binding inside the protected SQL statement.
 *
 * @api
 */
final readonly class ResourceCredentialWitnessData
{
    public function __construct(
        public string $table,
        public int|string $credentialId,
        public int|string $version,
        public string $idColumn = 'public_id',
        public string $versionColumn = 'ceiling_version',
        public string $ceilingColumn = 'ceiling_principal_id',
        public string $revokedColumn = 'revoked_at',
        public string $expiresColumn = 'expires_at',
        public ?string $organisationColumn = 'organisation_id',
    ) {
        foreach ([$table, $idColumn, $versionColumn, $ceilingColumn, $revokedColumn, $expiresColumn, $organisationColumn] as $identifier) {
            if ($identifier !== null && preg_match('/\A[a-zA-Z_][a-zA-Z0-9_]{0,62}\z/', $identifier) !== 1) {
                throw new InvalidArgumentException('Invalid registered credential SQL identifier.');
            }
        }
    }
}

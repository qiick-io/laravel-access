<?php

declare(strict_types=1);

namespace Qiick\Access\Erasure;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\Access\Laravel\MigrationSettings;
use Qiick\Access\Principals\EloquentPrincipalDirectory;

/**
 * The person an erasure or an export is about, checked once at the trust
 * boundary both share: the identity model built without reading a user row
 * (the product can resume an erasure with only its encrypted subject
 * snapshot), its key, the one connection every store is read on, and the
 * normalised scope.
 *
 * @internal
 */
final readonly class ErasureSubject
{
    /**
     * @param  list<string>  $publicIds  lower-case
     */
    private function __construct(
        public Model&Authenticatable $user,
        public int|string $key,
        public Connection $connection,
        public array $publicIds,
        public ?string $organisationId,
    ) {}

    /**
     * @param  string  $operation  "erasure" or "export", named in the messages
     * @param  list<string>  $publicIds  the subject's principal and credential UUIDs
     * @param  list<string>  $identifiers  free-text markers supplied by the product
     *
     * @throws InvalidArgumentException when the inputs are invalid
     * @throws LogicException when the users model or the connections cannot hold the subject
     */
    public static function resolve(
        string $operation,
        string $userId,
        string $userPublicId,
        array $publicIds,
        array $identifiers,
        ?string $organisationId,
        EloquentPrincipalDirectory $principals,
        DatabaseManager $database,
    ): self {
        self::assertValidArguments($operation, $userPublicId, $publicIds, $identifiers, $organisationId);

        $user = new (MigrationSettings::userModel());

        if (! $user instanceof Authenticatable) {
            throw new LogicException('Access '.$operation.' requires an authenticatable Eloquent users model.');
        }

        $key = self::subjectKey($operation, $user, $userId);
        $user->setRawAttributes([$user->getAuthIdentifierName() => $key]);
        $connection = $principals->erasureConnection();

        if ($connection->getName() !== $user->getConnection()->getName() || $connection->getName() !== $database->getDefaultConnection()) {
            throw new LogicException('Access '.$operation.' requires principals, users, groups and Spatie grants on the default connection.');
        }

        return new self(
            $user,
            $key,
            $connection,
            array_map(strtolower(...), $publicIds),
            $organisationId === null ? null : strtolower($organisationId),
        );
    }

    /**
     * @param  list<string>  $publicIds
     * @param  list<string>  $identifiers
     *
     * @throws InvalidArgumentException when the inputs are invalid
     */
    private static function assertValidArguments(string $operation, string $userPublicId, array $publicIds, array $identifiers, ?string $organisationId): void
    {
        if (! Str::isUuid($userPublicId)
            || ($organisationId !== null && ! Str::isUuid($organisationId))
            || ! array_is_list($publicIds) || ! array_is_list($identifiers)) {
            throw new InvalidArgumentException("Invalid access {$operation} arguments.");
        }

        foreach ($publicIds as $publicId) {
            if (! is_string($publicId) || ! Str::isUuid($publicId)) {
                throw new InvalidArgumentException("Invalid access {$operation} public identifier.");
            }
        }

        foreach ($identifiers as $identifier) {
            if (! is_string($identifier) || trim($identifier) === '') {
                throw new InvalidArgumentException("Invalid access {$operation} free-text identifier.");
            }
        }
    }

    /**
     * Bind numeric keys as integers to avoid a lossy string comparison against bigint.
     *
     * @throws InvalidArgumentException when the user key is neither a UUID nor a non-negative integer
     */
    private static function subjectKey(string $operation, Model $user, string $userId): int|string
    {
        $key = Str::isUuid($userId) && $user->getKeyType() === 'string'
            ? strtolower($userId)
            : filter_var($userId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);

        if ($key === false) {
            throw new InvalidArgumentException("Invalid access {$operation} user key.");
        }

        return $key;
    }
}

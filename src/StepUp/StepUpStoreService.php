<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Closure;
use Illuminate\Database\DatabaseManager;
use Illuminate\Support\Facades\Crypt;
use RuntimeException;

/**
 * Serialize writes per account on the same connection as the protected mutation.
 *
 * @internal
 */
final class StepUpStoreService
{
    public const string TABLE = 'access_step_up_states';

    public function __construct(private readonly DatabaseManager $database) {}

    public static function accountKey(string $userId): string
    {
        return hash_hmac('sha256', $userId, Crypt::getKey());
    }

    public static function databaseExpiry(?int $timestamp): ?string
    {
        return $timestamp === null ? null : gmdate('Y-m-d H:i:s', $timestamp);
    }

    /**
     * @template TResult
     *
     * @param  Closure(StepUpStateService): TResult  $operation
     * @return TResult
     */
    public function write(string $userId, Closure $operation): mixed
    {
        $connection = $this->database->connection();
        $account = self::accountKey($userId);

        return $connection->transaction(function () use ($connection, $account, $operation): mixed {
            $row = $connection->table(self::TABLE)->where('account_key', $account);
            $connection->table(self::TABLE)->insertOrIgnore([
                'account_key' => $account,
                'payload' => Crypt::encrypt([]),
                'expires_at' => self::databaseExpiry(now()->getTimestamp()),
            ]);
            $payload = $row->lockForUpdate()->value('payload');

            if (! is_string($payload)) {
                throw new RuntimeException('Step-up state is unavailable.');
            }

            /** @var array<string, array{expires: ?int, value: mixed}> $entries */
            $entries = Crypt::decrypt($payload);
            $state = new StepUpStateService($entries);
            $result = $operation($state);

            if ($state->entries === []) {
                $row->delete();
            } else {
                $row->update(['payload' => Crypt::encrypt($state->entries), 'expires_at' => self::databaseExpiry($state->expiresAt())]);
            }

            return $result;
        });
    }

    public function prune(string $account, int $asOf): void
    {
        $connection = $this->database->connection();
        $connection->transaction(function () use ($connection, $account, $asOf): void {
            $row = $connection->table(self::TABLE)->where('account_key', $account)->where('expires_at', '<=', self::databaseExpiry($asOf));
            $payload = $row->lockForUpdate()->value('payload');

            if (! is_string($payload)) {
                return;
            }

            /** @var array<string, array{expires: ?int, value: mixed}> $entries */
            $entries = Crypt::decrypt($payload);
            $state = new StepUpStateService($entries);

            if ($state->entries === []) {
                $row->delete();
            } else {
                $row->update(['payload' => Crypt::encrypt($state->entries), 'expires_at' => self::databaseExpiry($state->expiresAt())]);
            }
        });
    }
}

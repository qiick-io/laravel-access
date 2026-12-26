<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Closure;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\DetectsConcurrencyErrors;
use Illuminate\Support\Facades\Crypt;
use RuntimeException;
use Throwable;

/**
 * Serialize writes per account on the same connection as the protected mutation.
 *
 * @internal
 */
final class StepUpStoreService
{
    use DetectsConcurrencyErrors;

    public const string TABLE = 'access_step_up_states';

    private const int LOCK_ATTEMPTS = 3;

    public function __construct(private readonly DatabaseManager $database) {}

    public static function accountKey(string $userId): string
    {
        return hash_hmac('sha256', $userId, Crypt::getKey());
    }

    /** @return non-empty-list<string> Current key followed by retained keys, newest first. */
    public static function accountKeys(string $userId): array
    {
        $keys = [self::accountKey($userId)];

        foreach (Crypt::getPreviousKeys() as $key) {
            if (is_string($key)) {
                $keys[] = hash_hmac('sha256', $userId, $key);
            }
        }

        return $keys;
    }

    public static function databaseExpiry(?int $timestamp): ?string
    {
        return $timestamp === null ? null : gmdate('Y-m-d H:i:s', $timestamp);
    }

    /**
     * Look at the state without a lock. The answer can be stale and changes are
     * dropped, so decide in write() before acting on what it finds.
     *
     * @template TResult
     *
     * @param  Closure(StepUpStateService): TResult  $operation
     * @return TResult
     */
    public function read(string $userId, Closure $operation): mixed
    {
        // A replica may not have the attempt yet.
        $payloads = $this->database->connection()->table(self::TABLE)->useWritePdo()
            ->whereIn('account_key', self::accountKeys($userId))->pluck('payload', 'account_key');
        $entries = [];

        foreach (self::accountKeys($userId) as $key) {
            $payload = $payloads->get($key);

            if (is_string($payload)) {
                /** @var array<string, array{expires: ?int, value: mixed}> $entries */
                $entries = Crypt::decrypt($payload);

                break;
            }
        }

        return $operation(new StepUpStateService($entries));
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
        $keys = self::accountKeys($userId);
        $account = array_shift($keys);
        $previous = array_diff(array_unique($keys), [$account]);

        $canRetry = $connection->transactionLevel() === 0;
        $hasStarted = false;
        $write = function () use ($connection, $account, $previous, $operation, &$hasStarted): mixed {
            $row = $connection->table(self::TABLE)->where('account_key', $account);
            $emptyPayload = Crypt::encrypt([]);
            // Take the write lock directly, including on conflict. A duplicate-key
            // shared lock followed by a locking read can deadlock on InnoDB.
            $connection->table(self::TABLE)->upsert([
                'account_key' => $account,
                'payload' => $emptyPayload,
            ], ['account_key'], ['account_key']);
            $payload = $row->lockForUpdate()->value('payload');

            if (! is_string($payload)) {
                throw new RuntimeException('Step-up state is unavailable.');
            }

            if ($previous !== []) {
                $legacy = $connection->table(self::TABLE)->whereIn('account_key', $previous);

                if ($payload === $emptyPayload) {
                    $previousPayloads = (clone $legacy)->orderBy('account_key')->lockForUpdate()->pluck('payload', 'account_key');

                    foreach ($previous as $key) {
                        $candidate = $previousPayloads->get($key);

                        if (is_string($candidate)) {
                            $payload = $candidate;

                            break;
                        }
                    }
                }

                // Once current state exists it is authoritative. Never restore an
                // old confirmation or claim that current state already consumed.
                $legacy->delete();
            }

            /** @var array<string, array{expires: ?int, value: mixed}> $entries */
            $entries = Crypt::decrypt($payload);
            $state = new StepUpStateService($entries);
            $hasStarted = true;
            $result = $operation($state);

            if ($state->entries === []) {
                $row->delete();
            } else {
                $row->update(['payload' => Crypt::encrypt($state->entries), 'expires_at' => self::databaseExpiry($state->expiresAt())]);
            }

            return $result;
        };

        for ($attempt = 1; ; $attempt++) {
            try {
                return $connection->transaction($write);
            } catch (Throwable $exception) {
                // Caller-owned transactions and mutations cannot be replayed here.
                if (! $canRetry || $hasStarted || $attempt >= self::LOCK_ATTEMPTS || ! $this->causedByConcurrencyError($exception)) {
                    throw $exception;
                }
            }
        }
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

            try {
                /** @var array<string, array{expires: ?int, value: mixed}> $entries */
                $entries = Crypt::decrypt($payload);
            } catch (DecryptException) {
                // The row is expired and its retired key can no longer recover it.
                $row->delete();

                return;
            }
            $state = new StepUpStateService($entries);

            if ($state->entries === []) {
                $row->delete();
            } else {
                $row->update(['payload' => Crypt::encrypt($state->entries), 'expires_at' => self::databaseExpiry($state->expiresAt())]);
            }
        });
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Access\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Qiick\Access\StepUp\StepUpStoreService;

/**
 * Remove expired state without touching account-level lockouts.
 *
 * @internal
 */
final class PruneStepUpStateCommand extends Command
{
    protected $signature = 'access:prune-step-up {--dry-run}';

    protected $description = 'Prune expired step-up state';

    private const int CHUNK_SIZE = 500;

    public function handle(StepUpStoreService $store): int
    {
        $now = now()->getTimestamp();
        $expired = DB::table(StepUpStoreService::TABLE)->where('expires_at', '<=', StepUpStoreService::databaseExpiry($now));

        if ($this->option('dry-run')) {
            $this->info((string) $expired->count());

            return self::SUCCESS;
        }

        $expired->chunkById(self::CHUNK_SIZE, static function ($rows) use ($now, $store): void {
            foreach ($rows as $row) {
                if (is_string($row->account_key)) {
                    $store->prune($row->account_key, $now);
                }
            }
        }, 'account_key');

        return self::SUCCESS;
    }
}

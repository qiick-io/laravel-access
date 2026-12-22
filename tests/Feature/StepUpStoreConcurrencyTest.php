<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;

it('serializes first access and subsequent updates to one step-up account', function (): void {
    if (! function_exists('pcntl_fork')) {
        $this->markTestSkipped('This engine test needs pcntl.');
    }

    $migration = require dirname(__DIR__, 2).'/database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php';
    $migration->up();
    $iterations = 30;
    $this->freezeTime();
    $store = app(StepUpStoreService::class);

    for ($index = 0; $index < $iterations; $index++) {
        $store->write("transient-{$index}", static fn (StepUpStateService $state) => $state->put('observation', true, now()->getTimestamp() + 1));
    }

    $this->travel(2)->seconds();
    // Fork before any child creates a PDO. Transaction state is never shared.
    DB::purge();
    [$start, $ready] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $children = [];

    try {
        for ($worker = 0; $worker < 4; $worker++) {
            $pid = pcntl_fork();

            if ($pid === 0) {
                fclose($start);

                try {
                    if (stream_socket_recvfrom($ready, 1) !== 's') {
                        exit(2);
                    }

                    $store = app(StepUpStoreService::class);

                    for ($index = 0; $index < $iterations; $index++) {
                        $store->write('shared-account', static function (StepUpStateService $state): void {
                            $state->put('observations', (int) $state->get('observations') + 1);
                        });
                        $store->write("transient-{$index}", static fn (StepUpStateService $state) => $state->get('observation'));
                    }

                    exit(0);
                } catch (Throwable $exception) {
                    fwrite(STDERR, $exception->getMessage().PHP_EOL);
                    exit(1);
                }
            }

            expect($pid)->toBeGreaterThan(0);
            $children[] = $pid;
        }
    } finally {
        fclose($ready);
        fwrite($start, str_repeat('s', count($children)));
        fclose($start);

        $statuses = [];

        foreach ($children as $pid) {
            pcntl_waitpid($pid, $status);
            $statuses[] = $status;
        }

        try {
            expect($statuses)->toBe([0, 0, 0, 0])
                ->and(app(StepUpStoreService::class)->write('shared-account', static fn (StepUpStateService $state) => $state->get('observations')))
                ->toBe(count($children) * $iterations)
                ->and(DB::table(StepUpStoreService::TABLE)->count())->toBe(1);
        } finally {
            $migration->down();
        }
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'Server database row locking only')->group('engines');

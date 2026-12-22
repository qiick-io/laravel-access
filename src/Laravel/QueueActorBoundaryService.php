<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Queue\Events\JobAttempted;
use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Qiick\Access\EffectivePermissionResolver;
use WeakMap;

/**
 * Keep actor and team frames until the matching queue job has finished running.
 *
 * @internal
 */
final class QueueActorBoundaryService
{
    public function listen(Dispatcher $events, bool $hasSyncAttemptEvent): void
    {
        $stamper = static fn (): ActorPayloadStamper => Container::getInstance()->make(ActorPayloadStamper::class);
        $teamBoundary = static fn (): SpatieTeamQueueBoundary => Container::getInstance()->make(SpatieTeamQueueBoundary::class);
        $frames = new WeakMap;

        $events->listen(JobProcessing::class, static function (JobProcessing $event) use ($stamper, $teamBoundary, $frames): void {
            EffectivePermissionResolver::flushIfResolved();
            $teamBoundary()->begin($event->connectionName);
            $stamper()->beginJob($event->job->payload(), $event->connectionName);
            $frames[$event->job] = true;
        });

        $endJob = static function (JobAttempted|JobProcessed|JobFailed|JobExceptionOccurred $event) use ($stamper, $teamBoundary, $frames): void {
            if (! isset($frames[$event->job])) {
                return;
            }

            unset($frames[$event->job]);
            $stamper()->endJob($event->connectionName);
            $teamBoundary()->end($event->connectionName);
            EffectivePermissionResolver::flushIfResolved();
        };

        $events->listen(JobAttempted::class, $endJob);

        // Early Laravel 12 SyncQueue has no finally event. An uncaught exception
        // precedes its failed callback, while manual fail() can run inside handle().
        if (! $hasSyncAttemptEvent) {
            $events->listen(JobProcessed::class, static function (JobProcessed $event) use ($endJob): void {
                if (! QueueConnectionSettings::isAsync($event->connectionName)) {
                    $endJob($event);
                }
            });
            $events->listen(JobExceptionOccurred::class, static function (JobExceptionOccurred $event) use ($frames, $endJob): void {
                if (! QueueConnectionSettings::isAsync($event->connectionName) && isset($frames[$event->job])) {
                    if ($event->job->isDeleted()) {
                        $endJob($event);
                    } else {
                        $frames[$event->job] = false;
                    }
                }
            });
            $events->listen(JobFailed::class, static function (JobFailed $event) use ($frames, $endJob): void {
                if (($frames[$event->job] ?? true) === false) {
                    $endJob($event);
                }
            });
        }
    }
}

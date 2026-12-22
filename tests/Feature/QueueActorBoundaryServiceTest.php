<?php

declare(strict_types=1);

use Illuminate\Events\Dispatcher;
use Illuminate\Queue\Events\JobAttempted;
use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Jobs\SyncJob;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\QueueActorBoundaryService;
use Spatie\Permission\PermissionRegistrar;

it('keeps the legacy sync scope until the matching job returns or finishes its failure callback', function (string $completion): void {
    $events = new Dispatcher(app());
    (new QueueActorBoundaryService)->listen($events, hasSyncAttemptEvent: false);
    $team = app(PermissionRegistrar::class);
    $parent = new ActorContextData(ActorKindEnum::WebSession, null);
    $child = new ActorContextData(ActorKindEnum::ApiKey, null, 'job-credential');
    $job = new SyncJob(app(), '{}', 'sync', 'default');
    $other = new SyncJob(app(), '{}', 'sync', 'default');
    $exception = new RuntimeException('fixture failure');

    $team->setPermissionsTeamId('request-team');
    AccessContext::enter($parent);
    $events->dispatch(new JobProcessing('sync', $job));
    AccessContext::enter($child);
    $team->setPermissionsTeamId('job-team');

    $events->dispatch(new JobProcessed('sync', $other));
    $events->dispatch(new JobExceptionOccurred('sync', $other, $exception));
    $events->dispatch(new JobFailed('sync', $job, $exception));
    expect(AccessContext::current())->toBe($child)->and($team->getPermissionsTeamId())->toBe('job-team');

    if ($completion === 'returned') {
        $events->dispatch(new JobProcessed('sync', $job));
    } else {
        if ($completion === 'already failed') {
            $job->delete();
        }

        $events->dispatch(new JobExceptionOccurred('sync', $job, $exception));

        if ($completion === 'threw') {
            expect(AccessContext::current())->toBe($child)->and($team->getPermissionsTeamId())->toBe('job-team');
            $events->dispatch(new JobFailed('sync', $job, $exception));
        }
    }

    expect(AccessContext::current())->toBe($parent)->and($team->getPermissionsTeamId())->toBe('request-team');
})->with(['returned', 'already failed', 'threw']);

it('uses the finally event for modern sync jobs and database workers', function (string $connection, bool $hasSyncAttemptEvent): void {
    $events = new Dispatcher(app());
    (new QueueActorBoundaryService)->listen($events, $hasSyncAttemptEvent);
    config()->set('queue.connections.fixture_worker.driver', 'database');
    $team = app(PermissionRegistrar::class);
    $parent = new ActorContextData(ActorKindEnum::WebSession, null);
    $child = new ActorContextData(ActorKindEnum::ApiKey, null, 'job-credential');
    $job = new SyncJob(app(), '{}', $connection, 'default');
    $exception = new RuntimeException('fixture failure');

    $team->setPermissionsTeamId('request-team');
    AccessContext::enter($parent);
    $events->dispatch(new JobProcessing($connection, $job));
    AccessContext::enter($child);
    $team->setPermissionsTeamId('job-team');

    $events->dispatch(new JobProcessed($connection, $job));
    $events->dispatch(new JobExceptionOccurred($connection, $job, $exception));
    $events->dispatch(new JobFailed($connection, $job, $exception));
    expect(AccessContext::current())->toBe($child)->and($team->getPermissionsTeamId())->toBe('job-team');

    $events->dispatch(new JobAttempted($connection, $job));
    expect(AccessContext::current())->toBe($hasSyncAttemptEvent ? $parent : null)
        ->and($team->getPermissionsTeamId())->toBe($hasSyncAttemptEvent ? 'request-team' : null);
})->with([['sync', true], ['fixture_worker', false]]);

<?php

declare(strict_types=1);

/*
 * Stand-ins for the events the package listens to by name. Octane is not a dev dependency, and tests that
 * need no Octane must not see these classes, so a test loads this file itself.
 */

namespace Laravel\Octane\Events;

final class RequestReceived {}

final class RequestTerminated {}

final class TaskTerminated {}

final class TickTerminated {}

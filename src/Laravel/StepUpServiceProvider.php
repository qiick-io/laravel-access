<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Auth\Events\Logout;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Qiick\Access\Console\Commands\PruneStepUpStateCommand;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Http\Controllers\StepUpController;
use Qiick\Access\StepUp\StepUpProtectionService;
use Qiick\Access\StepUp\StepUpService;
use RuntimeException;

/**
 * Register the module only after a product opts into the shared assurance policy.
 *
 * @internal
 */
final class StepUpServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->scoped(StepUpService::class);
        $this->app->scoped(StepUpProtectionService::class);
    }

    public function boot(): void
    {
        $this->app->booted(function (): void {
            if (! $this->app->bound(StepUpProductContract::class)) {
                throw new RuntimeException('Step-up requires a product binding for '.StepUpProductContract::class.'.');
            }
            $guard = config()->string('access.step_up.guard');

            if (config("auth.guards.{$guard}.driver") !== 'session' || ! in_array($guard, config()->array('access.web_guards'), true)
                || in_array($guard, config()->array('access.api_guards'), true) || config('session.driver') === 'cookie') {
                throw new RuntimeException('Step-up requires a first-party guard with server-side sessions.');
            }
            $timeout = config('auth.password_timeout');
            $skew = config('access.step_up.oidc_clock_skew');

            if (! is_int($timeout) || $timeout < 1 || $timeout > StepUpService::FRESHNESS || ! is_int($skew) || $skew < 0 || $skew > 60) {
                throw new RuntimeException('Set auth.password_timeout to 1–300 seconds and access.step_up.oidc_clock_skew to 0–60 seconds.');
            }
        });

        if (! $this->app->routesAreCached()) {
            Route::middleware('web')->prefix('user/step-up')->name('access.step-up.')->group(static function (): void {
                Route::post('begin', [StepUpController::class, 'begin'])->name('begin');
                Route::post('verify', [StepUpController::class, 'verify'])->name('verify');
                Route::get('callback', [StepUpController::class, 'callback'])->name('callback');
            });
        }

        $this->app->make('events')->listen(Logout::class, static function (Logout $event): void {
            $request = app(Request::class);
            $identifier = $event->user?->getAuthIdentifier();

            if ($event->guard === config('access.step_up.guard') && (is_string($identifier) || is_int($identifier)) && $request->hasSession()) {
                app(StepUpService::class)->invalidateSession((string) $identifier, $request->session()->getId());
            }
        });

        $this->loadMigrationsFrom(__DIR__.'/../../database/migrations/step-up');

        if ($this->app->runningInConsole()) {
            $this->commands([PruneStepUpStateCommand::class]);
            $this->callAfterResolving(Schedule::class, static function (Schedule $schedule): void {
                $schedule->command(PruneStepUpStateCommand::class)->daily()->onOneServer()->withoutOverlapping();
            });
        }
    }
}

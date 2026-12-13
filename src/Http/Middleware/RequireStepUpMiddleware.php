<?php

declare(strict_types=1);

namespace Qiick\Access\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Qiick\Access\StepUp\StepUpProtectionService;
use Symfony\Component\HttpFoundation\Response;

/**
 * Preserve Laravel's confirmation redirect and JSON status for protected browser routes.
 *
 * @api
 */
final class RequireStepUpMiddleware
{
    public function __construct(private readonly StepUpProtectionService $protection) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        if ($this->protection->hasRecentConfirmation($request)) {
            return $next($request);
        }

        if ($request->expectsJson()) {
            return response()->json(['message' => __('Password confirmation required.')], 423)->header('Cache-Control', 'no-store');
        }

        if ($request->isMethod('GET')) {
            $request->session()->put('url.intended', '/'.ltrim($request->getRequestUri(), '/'));
        }

        return redirect()->route('password.confirm')->header('Cache-Control', 'no-store');
    }
}

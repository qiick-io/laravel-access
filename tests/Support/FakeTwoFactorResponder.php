<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support;

use Illuminate\Http\Request;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Symfony\Component\HttpFoundation\Response;

/**
 * TwoFactorResponderContract stub so AccessServiceProvider boot checks pass in Testbench.
 */
final class FakeTwoFactorResponder implements TwoFactorResponderContract
{
    public function enrol(Request $request): Response
    {
        return new Response('enrol', 302);
    }

    public function unavailable(): Response
    {
        return new Response('unavailable', 503);
    }
}

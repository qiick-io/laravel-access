<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Illuminate\Http\Request;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Symfony\Component\HttpFoundation\Response;

/**
 * Distinguishes enrolment from unavailable-factor responses without a product's routes.
 *
 * @api
 */
final class FakeTwoFactorResponderService implements TwoFactorResponderContract
{
    use RefusesProductionUseTrait;

    /** @var list<int> */
    private array $responseStatuses = [];

    /** @throws \LogicException outside a unit-test run */
    public function __construct()
    {
        self::ensureUnitTestRun();
    }

    public function enrol(Request $request): Response
    {
        $this->responseStatuses[] = Response::HTTP_FOUND;

        return new Response('enrol', Response::HTTP_FOUND);
    }

    public function unavailable(): Response
    {
        $this->responseStatuses[] = Response::HTTP_SERVICE_UNAVAILABLE;

        return new Response('unavailable', Response::HTTP_SERVICE_UNAVAILABLE);
    }

    /**
     * HTTP statuses in the order the fake responded.
     *
     * @return list<int>
     */
    public function responseStatuses(): array
    {
        return $this->responseStatuses;
    }
}

<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Illuminate\Http\Request;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Symfony\Component\HttpFoundation\Response;

/**
 * Gives authorization tests a deterministic forbidden response.
 *
 * @api
 */
final class FakeAuthorizationResponderService implements AuthorizationResponderContract
{
    /** @var list<string> */
    private array $deniedPermissions = [];

    public function forbidden(Request $request, string $permission): Response
    {
        $this->deniedPermissions[] = $permission;

        return new Response('forbidden', Response::HTTP_FORBIDDEN);
    }

    /**
     * Permission names in the order they were denied.
     *
     * @return list<string>
     */
    public function deniedPermissions(): array
    {
        return $this->deniedPermissions;
    }
}

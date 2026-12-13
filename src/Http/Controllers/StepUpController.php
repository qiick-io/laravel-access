<?php

declare(strict_types=1);

namespace Qiick\Access\Http\Controllers;

use Illuminate\Http\Request;
use Qiick\Access\Data\StepUpResponseData;
use Qiick\Access\StepUp\StepUpService;
use Symfony\Component\HttpFoundation\Response;

/**
 * The product's normal web middleware supplies cookies, session and CSRF.
 *
 * @internal
 */
final class StepUpController
{
    public function __construct(private readonly StepUpService $stepUp) {}

    public function begin(Request $request): Response
    {
        return $this->response($this->stepUp->begin($request));
    }

    public function verify(Request $request): Response
    {
        return $this->response($this->stepUp->verify($request));
    }

    public function callback(Request $request): Response
    {
        $result = $this->stepUp->verify($request, isCallback: true);
        $path = $result->continuation;

        if ($result->status === 200) {
            // The product supplies a local GET continuation. Never put a proof in the URL.
            $isLocal = $path !== null && preg_match('~\A/(?!/)[^\x00-\x20\x5c\x7f]*\z~D', $path) === 1;

            return redirect()->to($isLocal ? $path : '/')->withHeaders($this->privateHeaders());
        }

        return $this->response($result);
    }

    private function response(StepUpResponseData $result): Response
    {
        return response()->json($result->body, $result->status)->withHeaders($this->privateHeaders());
    }

    /** @return array<string, string> */
    private function privateHeaders(): array
    {
        return ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer'];
    }
}

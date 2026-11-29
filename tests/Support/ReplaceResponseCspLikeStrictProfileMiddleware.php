<?php

declare(strict_types=1);

namespace Qiick\Oidc\Tests\Support;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Stands in for laravel-http-basics' strict CSP profile, which this package
 * does not require: the strict policy replaces any response CSP unless the
 * request carries `http_basics.keep_response_csp` set to exactly true
 * (SecurityHeaderBuilder::KEEP_RESPONSE_CSP_ATTRIBUTE).
 */
final class ReplaceResponseCspLikeStrictProfileMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        /** @var Response $response */
        $response = $next($request);

        if ($request->attributes->get('http_basics.keep_response_csp') !== true) {
            $response->headers->set('Content-Security-Policy', "frame-ancestors 'none'");
        }

        return $response;
    }
}

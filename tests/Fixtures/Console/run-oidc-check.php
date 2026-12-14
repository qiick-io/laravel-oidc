<?php

declare(strict_types=1);

/*
 * Runs `oidc:check` in a fresh process, the way a deploy pipeline does: a new
 * Testbench app registers the package provider and only then the command.
 * PublishedConfigDefaultsTest drives it to prove a boot-time refusal stops
 * the check too.
 */

use Illuminate\Contracts\Console\Kernel;
use Orchestra\Testbench\Foundation\Application;
use Qiick\Oidc\Laravel\OidcServiceProvider;

require dirname(__DIR__, 3).'/vendor/autoload.php';

try {
    $application = Application::create(options: ['extra' => ['providers' => [OidcServiceProvider::class]]]);
    $exitCode = $application->make(Kernel::class)->call('oidc:check');
} catch (Throwable $exception) {
    // As `artisan` does: an exception while booting is reported and fails the command.
    fwrite(STDERR, $exception->getMessage().PHP_EOL);
    $exitCode = 1;
}

exit($exitCode);

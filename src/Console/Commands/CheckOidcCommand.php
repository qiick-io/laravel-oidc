<?php

declare(strict_types=1);

namespace Qiick\Oidc\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Services\OidcSchemaService;
use Symfony\Component\Console\Formatter\OutputFormatter;

/**
 * Checks the deployed OIDC setup without accepting overrides or writing .env.
 */
final class CheckOidcCommand extends Command
{
    protected $signature = 'oidc:check';

    protected $description = 'Validate the active OpenID Connect setup for deployment';

    public function handle(ProviderConfigurationRepositoryContract $configurationRepository, SsoSettingsContract $settings, OidcSchemaService $schema): int
    {
        $hostProblem = OidcServiceProvider::hostConfigurationProblem();

        if ($hostProblem !== null) {
            $this->error($hostProblem);

            return self::FAILURE;
        }

        // A repository can require credentials before reporting readiness. The switch
        // still requests deploy checks when an enabled installation is incomplete.
        $isEnabled = $configurationRepository->isEnabled() || $settings->isEnabled();

        if (! $isEnabled && Config::boolean('oidc.enabled')) {
            $this->warn('Remove the stale oidc.enabled override. The active application settings disable OIDC.');
        }

        $problems = $schema->problems(Schema::connection(null), $isEnabled);

        if ($problems !== []) {
            foreach ($problems as $problem) {
                $this->error(OutputFormatter::escape($problem));
            }

            $this->error('Apply the current OIDC migrations. For a beta database, recreate the package tables as described in UPGRADING.md (Upgrading from a beta).');

            return self::FAILURE;
        }

        if (! $isEnabled) {
            $this->info('OIDC is disabled.');

            return self::SUCCESS;
        }

        return $this->call('oidc:configure');
    }
}

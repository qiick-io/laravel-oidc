<?php

declare(strict_types=1);

namespace Qiick\Oidc\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Schema;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Services\OidcSchemaService;
use Symfony\Component\Console\Formatter\OutputFormatter;

/**
 * Checks the deployed OIDC setup without accepting overrides or writing .env.
 */
final class CheckOidcCommand extends Command
{
    protected $signature = 'oidc:check';

    protected $description = 'Validate the active OpenID Connect setup for deployment';

    public function handle(ProviderConfigurationRepositoryContract $configurationRepository, OidcSchemaService $schema): int
    {
        $isEnabled = Config::boolean('oidc.enabled') || $configurationRepository->isEnabled();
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

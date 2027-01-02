#!/usr/bin/env bash
# Per-class mutation gate: every listed class must reach pest --mutate --min
# (default 95) on its own. One pest --mutate invocation per class (pcov).
# scripts/pest-mutate.sh refuses a score from mutants that ran no test, or from tests that always fail.
# Never --covered-only, never || true, and no @pest-mutate-ignore in src/.
#
# CI reserves the last two shards for OidcServiceProvider and Testing classes.
# Other classes are distributed by list position, with the configure command
# moved to a shorter shard. With one shard, every class runs. The PR plan can
# restrict the list through MUTATE_SCOPE=changed and MUTATE_CLASSES.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

min="${MUTATE_MIN:-95}"
shard="${MUTATE_SHARD:-1}"
shards="${MUTATE_SHARDS:-1}"
# Default scope: the feature suite (the integration groups need live IdPs).
paths="${MUTATE_PATHS:-tests/Feature}"
scope="${MUTATE_SCOPE:-all}"
selected_paths=''

case "$scope" in
  all)
    ;;
  changed)
    selected_paths="$(node -e '
      const changedPaths = JSON.parse(process.env.MUTATE_CLASSES ?? "[]");
      if (!Array.isArray(changedPaths) || !changedPaths.every((path) => typeof path === "string")) {
        throw new Error("MUTATE_CLASSES must be a JSON array of source paths.");
      }
      process.stdout.write(changedPaths.join("\n"));
    ')"
    ;;
  *)
    echo "MUTATE_SCOPE must be all or changed." >&2
    exit 2
    ;;
esac

# A shard outside 1..shards would run no class and pass: refuse it.
if ! [[ "${shards}" =~ ^[1-9][0-9]*$ && "${shard}" =~ ^[1-9][0-9]*$ ]] || (( shard > shards )); then
  echo "MUTATE_SHARD=${shard} is not within 1..MUTATE_SHARDS=${shards}" >&2
  exit 2
fi

runtime_shards=$(( shards - 1 ))
if (( shards > 2 )); then
  runtime_shards=$(( shards - 2 ))
fi
configure_command_shard=7

classes=(
  'Qiick\Oidc\Console\Commands\ConfigureOidcCommand'
  'Qiick\Oidc\Console\Commands\ImportLegacySubjectsCommand'
  'Qiick\Oidc\Console\Commands\PruneLogoutRevocationsCommand'
  'Qiick\Oidc\Data\AuthenticatedIdentityData'
  'Qiick\Oidc\Data\DiscoveryDocumentData'
  'Qiick\Oidc\Data\IdentitySessionData'
  'Qiick\Oidc\Data\LoginOptionsData'
  'Qiick\Oidc\Data\PersonNameData'
  'Qiick\Oidc\Data\ProviderConfigurationData'
  'Qiick\Oidc\Exceptions\LoginRefusedException'
  'Qiick\Oidc\Factories\OidcOutboundStackFactory'
  'Qiick\Oidc\Factories\SecretReaderFactory'
  'Qiick\Oidc\Http\Controllers\BackChannelLogoutController'
  'Qiick\Oidc\Http\Controllers\FrontChannelLogoutController'
  'Qiick\Oidc\Http\Controllers\OidcCallbackController'
  'Qiick\Oidc\Http\Controllers\OidcRedirectController'
  'Qiick\Oidc\Http\Controllers\PostLogoutReturnController'
  'Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware'
  'Qiick\Oidc\Laravel\OidcServiceProvider'
  'Qiick\Oidc\Listeners\EnforceSsoOnlyListener'
  'Qiick\Oidc\Listeners\PromotePendingIdentityListener'
  'Qiick\Oidc\Listeners\RecordFortifySecondFactorListener'
  'Qiick\Oidc\Models\Concerns\GuardsIdByDefaultTrait'
  'Qiick\Oidc\Models\Concerns\StoresUtcDatesTrait'
  'Qiick\Oidc\Models\OidcLogoutRevocation'
  'Qiick\Oidc\Models\UserIdentity'
  'Qiick\Oidc\Repositories\ConfigProviderConfigurationRepository'
  'Qiick\Oidc\Repositories\ConfigSsoSettingsRepository'
  'Qiick\Oidc\Services\AuthorizationCodeExchangeService'
  'Qiick\Oidc\Services\AuthorizationCodeFlowService'
  'Qiick\Oidc\Services\BackChannelLogoutService'
  'Qiick\Oidc\Services\Concerns\ChecksTwoFactorSecretTrait'
  'Qiick\Oidc\Services\Concerns\PagesUsersByKeyTrait'
  'Qiick\Oidc\Services\DiscoveryService'
  'Qiick\Oidc\Services\EloquentUserProvisioningService'
  'Qiick\Oidc\Services\FortifySecondFactorChallengeService'
  'Qiick\Oidc\Services\FrontChannelLogoutService'
  'Qiick\Oidc\Services\IdTokenValidatorService'
  'Qiick\Oidc\Services\IdentityIdentifierService'
  'Qiick\Oidc\Services\IdentityProviderBackoffService'
  'Qiick\Oidc\Services\IdentityProviderHttpService'
  'Qiick\Oidc\Services\IdentitySessionService'
  'Qiick\Oidc\Services\JwksService'
  'Qiick\Oidc\Services\JwtValidatorService'
  'Qiick\Oidc\Services\LandingPathService'
  'Qiick\Oidc\Services\LocalLoginUserProviderService'
  'Qiick\Oidc\Services\MultiFactorClaimService'
  'Qiick\Oidc\Services\OidcLoginService'
  'Qiick\Oidc\Services\OidcSchemaService'
  'Qiick\Oidc\Services\RoleBreakGlassPolicyService'
  'Qiick\Oidc\Services\RoleMappingService'
  'Qiick\Oidc\Services\RpInitiatedLogoutService'
  'Qiick\Oidc\Services\SessionRevocationService'
  'Qiick\Oidc\Services\SpatieRoleSynchronizationService'
  'Qiick\Oidc\Services\SsoLoginAuthorizationService'
  'Qiick\Oidc\Services\SsoOnlyEloquentUserProviderService'
  'Qiick\Oidc\Services\SsoOnlyModeService'
  'Qiick\Oidc\Services\StepUpAuthenticationService'
  'Qiick\Oidc\Services\UserLinkingService'
  'Qiick\Oidc\Services\UserinfoService'
  'Qiick\Oidc\Testing\FakeIdentityProvider'
  'Qiick\Oidc\Enums\LoginRefusalReasonEnum'
  'Qiick\Oidc\Erasure\ErasureReport'
  'Qiick\Oidc\Erasure\OidcEraser'
  'Qiick\Oidc\Export\OidcExporter'
  'Qiick\Oidc\Console\Commands\CheckOidcCommand'
)

status=0

# shellcheck disable=SC2086
bash scripts/pest-mutate.sh --baseline ${paths}

for index in "${!classes[@]}"; do
  class="${classes[$index]}"
  if (( shards > 1 )); then
    class_shard=$(( index % runtime_shards + 1 ))
    if [[ "$class" == 'Qiick\Oidc\Laravel\OidcServiceProvider' ]]; then
      # About 330 mutants, each of which boots the package: a shard of its own.
      class_shard=$(( runtime_shards + 1 ))
    elif (( shards > 2 )) && [[ "$class" == Qiick\\Oidc\\Testing\\* ]]; then
      class_shard=$shards
    elif (( runtime_shards >= configure_command_shard )) && [[ "$class" == 'Qiick\Oidc\Console\Commands\ConfigureOidcCommand' ]]; then
      # Its previous shard took 41 minutes. Move the 13-minute command to a shorter shard.
      class_shard=$configure_command_shard
    fi
    if (( class_shard != shard )); then
      continue
    fi
  fi

  relative_path="${class#Qiick\\Oidc\\}"
  source_path="src/${relative_path//\\//}.php"
  if [[ "$scope" == changed && $'\n'"$selected_paths"$'\n' != *$'\n'"$source_path"$'\n'* ]]; then
    continue
  fi

  class_paths="$paths"
  class_options=(--mutate --class="${class}" --min="${min}")
  if [[ -z "${MUTATE_PATHS:-}" && "$class" == 'Qiick\Oidc\Testing\FakeIdentityProvider' ]]; then
    # Most feature tests use the fake. Its own tests and the clients of its DNS
    # and signing seams exercise its behaviour without replaying every login.
    class_paths="tests/Feature/FakeIdentityProviderTest.php tests/Feature/DiscoveryTest.php tests/Feature/AuthorizationCodeFlowTest.php tests/Feature/SigningAlgorithmTest.php"
  fi
  if [[ -z "${MUTATE_PATHS:-}" && "$class" == Qiick\\Oidc\\Erasure\\* ]]; then
    class_paths="tests/Feature/OidcEraserTest.php tests/Erasure"
  fi
  if [[ -z "${MUTATE_PATHS:-}" && ( "$class" == 'Qiick\Oidc\Services\SessionRevocationService' || "$class" == 'Qiick\Oidc\Http\Controllers\BackChannelLogoutController' ) ]]; then
    # The retry of a locked ledger only runs outside the transaction that wraps each feature test.
    class_paths="${paths} tests/Concurrency/LogoutTransactionTest.php"
  fi
  if [[ -z "${MUTATE_PATHS:-}" && "$class" == 'Qiick\Oidc\Laravel\OidcServiceProvider' ]]; then
    # Every feature test boots the provider: only the tests of its own wiring, the ones that fail first in front.
    provider_tests=(
      tests/Feature/ServiceProviderTest.php
      tests/Feature/PublishedConfigDefaultsTest.php
      tests/Feature/DefaultBindingsTest.php
      tests/Feature/RoutesExceptTest.php
      tests/Feature/RoutesPrefixTest.php
      tests/Feature/LandingPathTest.php
      tests/Feature/SsoSettingsContractTest.php
      tests/Feature/BackChannelLogoutTest.php
      tests/Feature/FrontChannelLogoutTest.php
      tests/Feature/LogoutRevocationPruningTest.php
      tests/Feature/MultiFactorTest.php
      tests/Feature/RoleMappingTest.php
      tests/Feature/SsoOnlyModeTest.php
      tests/Feature/OidcOutboundIsolationTest.php
      tests/Feature/SsoLoginTest.php
      tests/Feature/LogoutRevocationDurabilityTest.php
      tests/Feature/OidcEraserTest.php
    )
    class_paths="${provider_tests[*]}"
  fi
  if [[ "$class" == 'Qiick\Oidc\Enums\LoginRefusalReasonEnum' ]]; then
    # Pest currently produces zero mutants for the enum's literal match arms.
    # The feature suite checks every case, and any future mutants still need 95%.
    class_options+=(--ignore-min-score-on-zero-mutations)
  fi
  if [[ "$class" == 'Qiick\Oidc\Factories\SecretReaderFactory' ]]; then
    # One object creation and a closure that returns it: Pest creates no mutants.
    # The dump, export and trace tests of the data objects check it; future mutants still need 95%.
    class_options+=(--ignore-min-score-on-zero-mutations)
  fi
  if [[ "$class" == 'Qiick\Oidc\Services\SsoLoginAuthorizationService' ]]; then
    # Only array writes, isset() and unset(), which Pest does not mutate.
    # SsoOnlyModeTest checks guard, user and one-time use; future mutants still need 95%.
    class_options+=(--ignore-min-score-on-zero-mutations)
  fi
  echo "==> mutate ${class} (min=${min}, shard ${shard}/${shards})"
  # shellcheck disable=SC2086
  if ! bash scripts/pest-mutate.sh "${class_options[@]}" ${class_paths} "$@"; then
    status=1
  fi
done

exit "${status}"

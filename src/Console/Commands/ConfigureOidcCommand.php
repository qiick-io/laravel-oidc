<?php

declare(strict_types=1);

namespace Qiick\Oidc\Console\Commands;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\FileStore;
use Illuminate\Console\Command;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\MissingAttributeException;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;
use InvalidArgumentException;
use Qiick\Oidc\Contracts\BreakGlassPolicyContract;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\SecondFactorChallengeContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Data\DiscoveryDocumentData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Qiick\Oidc\Exceptions\OidcException;
use Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware;
use Qiick\Oidc\Laravel\OidcServiceProvider;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use Qiick\Oidc\Repositories\ConfigProviderConfigurationRepository;
use Qiick\Oidc\Services\DiscoveryService;
use Qiick\Oidc\Services\FortifySecondFactorChallengeService;
use Qiick\Oidc\Services\IdentityProviderHttpService;
use Qiick\Oidc\Services\JwtValidatorService;
use Qiick\Oidc\Services\LandingPathService;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * `php artisan oidc:configure`: checks an SSO setup end to end, so a human or
 * an agent can configure it without clicking through the login (design
 * section 4, "Agent-first").
 *
 * It reads the current settings, overridden by the options, then checks the
 * discovery document and the capabilities it advertises, the JWKS, the
 * signing algorithms, the redirect and logout URIs, the login page, the app time zone,
 * whether the cache store can make each login state single-use, the
 * session lifetime and driver, the logout check of every middleware group with a session,
 * the remember-me cookie, the front-channel logout setup when it is on, MFA and, in SSO-only mode,
 * that a break-glass account exists. It
 * prints the URIs to register at the IdP. With `--write-env` it writes the
 * settings to `.env`, only when no check failed. `--json` prints a machine
 * readable report. The exit code is 0 without failures, 1 otherwise.
 *
 * It never prints the client secret.
 */
final class ConfigureOidcCommand extends Command
{
    protected $signature = 'oidc:configure
        {--issuer= : Issuer URL, exactly as the IdP publishes it}
        {--client-id= : Client id registered at the IdP}
        {--client-secret= : Client secret (omit for a public client)}
        {--write-env : Write OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET to .env when every check passes}
        {--json : Print the report as JSON}';

    protected $description = 'Check the OpenID Connect setup against the IdP and print the URIs to register there';

    /** Only the names are needed: the package requires neither illuminate/session nor laravel/sanctum. */
    private const array SESSION_MIDDLEWARE = [
        'Illuminate\Session\Middleware\StartSession',
        'Laravel\Sanctum\Http\Middleware\EnsureFrontendRequestsAreStateful',
    ];

    /**
     * @var list<array{check: string, status: 'ok'|'warning'|'failure', detail: string}>
     */
    private array $results = [];

    /**
     * The IdP's advertised capabilities, for the JSON
     * report; null until discovery succeeded.
     *
     * @var array<string, bool|list<string>|null>|null
     */
    private ?array $capabilities = null;

    public function handle(
        IdentityProviderHttpService $identityProviderHttp,
        BreakGlassPolicyContract $breakGlassPolicy,
        SecondFactorChallengeContract $secondFactorChallenge,
    ): int {
        $this->results = [];
        $this->capabilities = null;
        $this->applyOptions();

        return $this->runChecks($identityProviderHttp, $breakGlassPolicy, $secondFactorChallenge, $this->laravel->make(SsoSettingsContract::class));
    }

    private function runChecks(
        IdentityProviderHttpService $identityProviderHttp,
        BreakGlassPolicyContract $breakGlassPolicy,
        SecondFactorChallengeContract $secondFactorChallenge,
        SsoSettingsContract $settings,
    ): int {
        $configuration = $this->resolveConfiguration($this->configurationRepository($settings));
        $hostProblem = OidcServiceProvider::hostConfigurationProblem();

        if ($hostProblem !== null) {
            $this->record('host settings', 'failure', $hostProblem);
        }

        if ($configuration !== null) {
            $discovery = $this->discoveryService($hostProblem);
            $discoveryDocument = $discovery === null ? null : $this->checkDiscovery($discovery, $configuration);

            if ($discoveryDocument !== null) {
                $this->checkSigningKeys($identityProviderHttp, $discoveryDocument);
                $this->checkCapabilities($discoveryDocument);
            }

            $this->checkClient($configuration);
            $this->checkRedirectUri($configuration->redirectUri);
            $this->checkPostLogoutRedirectUri($configuration->postLogoutRedirectUri);
            $this->checkLoginPage();
            $this->checkTimezone();

            // Both read the settings a host problem names, and would throw.
            if ($hostProblem === null) {
                $this->checkCacheStore();
                $this->checkSessionLifetime();
            }

            $this->checkFrontChannelLogout();
            $this->checkMultiFactor($secondFactorChallenge);
            $this->checkRoleMapping();
            $this->checkBreakGlass($breakGlassPolicy, $settings);
            $this->checkSessionDriver();
            $this->checkSessionMiddleware();
            $this->checkRememberCookie();
        }

        if (! $this->hasFailure() && $this->option('write-env')) {
            $this->writeEnvironment();
        }

        $hasFailure = $this->hasFailure();
        $urisToRegister = $configuration === null ? [] : $this->urisToRegister($configuration);

        $this->report($hasFailure, $urisToRegister);

        return $hasFailure ? self::FAILURE : self::SUCCESS;
    }

    /** Null for an undefined cache store, which `host settings` reports: discovery cannot run without a store. */
    private function discoveryService(?string $hostProblem): ?DiscoveryService
    {
        try {
            return $this->laravel->make(DiscoveryService::class);
        } catch (InvalidArgumentException $exception) {
            return $hostProblem !== null ? null : throw $exception;
        }
    }

    private function checkRoleMapping(): void
    {
        $claim = Config::get('oidc.roles.claim');
        $organisation = Config::get('oidc.roles.organisation');

        if (Config::boolean('oidc.roles.enabled')
            && ($claim === null || $claim === '' || $claim === 'orgs')
            && ($organisation === null || $organisation === '')) {
            $this->record('role mapping', 'warning', 'Set oidc.roles.organisation for the orgs claim, or configure a flat role claim.');
        }
    }

    /** Old published allowlists only work after the operator opts in to trust. */
    private function checkMultiFactor(SecondFactorChallengeContract $secondFactorChallenge): void
    {
        $hasAllowlist = $this->configuredStrings('oidc.mfa.amr_values') !== []
            || $this->configuredStrings('oidc.mfa.acr_values') !== [];
        $isProviderTrusted = Config::boolean('oidc.mfa.trust_provider');

        if ($hasAllowlist && ! $isProviderTrusted) {
            $this->record('identity provider MFA', 'failure', 'oidc.mfa.amr_values or oidc.mfa.acr_values is set while oidc.mfa.trust_provider is off. Enable trust for a verified IdP or clear both allowlists.');
        }

        if (! Config::boolean('oidc.mfa.required') || ($isProviderTrusted && $hasAllowlist) || ! $secondFactorChallenge instanceof FortifySecondFactorChallengeService) {
            return;
        }

        $configuredActiveColumn = Config::get('oidc.users.active_column');
        $activeColumn = is_string($configuredActiveColumn) && $configuredActiveColumn !== '' ? $configuredActiveColumn : null;

        try {
            if ($secondFactorChallenge->hasAvailableEnrollment(UserIdentity::userModel(), $activeColumn)) {
                return;
            }
        } catch (QueryException|MissingAttributeException) {
            $this->record('local MFA', 'failure', 'oidc.mfa.required is on. Cannot read Fortify enrollment from the configured user model; check the database and Fortify migrations.');

            return;
        }

        $this->record('local MFA', 'failure', 'oidc.mfa.required is on but no trusted IdP claims or usable local Fortify enrollment can satisfy it. Configure a trusted IdP or enable Fortify and enroll users before deployment.');
    }

    /**
     * Options override the current settings for this run only (and for
     * `--write-env`).
     */
    private function applyOptions(): void
    {
        foreach (['issuer' => 'oidc.issuer', 'client-id' => 'oidc.client_id', 'client-secret' => 'oidc.client_secret'] as $option => $configKey) {
            $value = $this->option($option);

            if (is_string($value) && $value !== '') {
                Config::set($configKey, $value);
            }
        }
    }

    /**
     * SSO is treated as on while checking, whatever the administrator's setting says, so the
     * setup can be checked before it is turned on. Only this run's copy of the default
     * repository sees it; the container and the other switches are left alone. An app's own
     * repository decides for itself.
     */
    private function configurationRepository(SsoSettingsContract $settings): ProviderConfigurationRepositoryContract
    {
        $repository = $this->laravel->make(ProviderConfigurationRepositoryContract::class);

        if (! $repository instanceof ConfigProviderConfigurationRepository) {
            return $repository;
        }

        return $this->laravel->make(ConfigProviderConfigurationRepository::class, ['settings' => new readonly class($settings) implements SsoSettingsContract
        {
            public function __construct(private SsoSettingsContract $settings) {}

            public function isEnabled(): bool
            {
                return true;
            }

            public function isUserProvisioningEnabled(): bool
            {
                return $this->settings->isUserProvisioningEnabled();
            }

            public function isAutoLinkEnabled(): bool
            {
                return $this->settings->isAutoLinkEnabled();
            }

            public function isSsoOnlyEnabled(): bool
            {
                return $this->settings->isSsoOnlyEnabled();
            }

            public function isFrontChannelLogoutEnabled(): bool
            {
                return $this->settings->isFrontChannelLogoutEnabled();
            }
        }]);
    }

    /**
     * Back-channel logout keeps a revocation only up to its retention ceiling. A longer session
     * could outlive it, so SessionRevocationService ends such sessions instead.
     */
    private function checkSessionLifetime(): void
    {
        if (! OidcLogoutRevocation::isSessionLifetimeCovered()) {
            $this->record('session lifetime', 'failure', 'session.lifetime exceeds oidc.backchannel_logout.max_retention_seconds: every SSO session would be treated as logged out. Lower session.lifetime or raise the retention ceiling.');
        }
    }

    /**
     * The session keeps the id_token for logout, and browsers drop a cookie above about 4 KB. The
     * callback would succeed and the next request would be a guest, without an error anywhere.
     */
    private function checkSessionDriver(): void
    {
        if (Config::get('session.driver') === 'cookie') {
            $this->record('session driver', 'failure', 'session.driver is cookie: the session with the id_token is too large for a browser cookie, so an SSO login is lost on the next request. Use a server-side driver (database, redis, file).');
        }
    }

    private function resolveConfiguration(ProviderConfigurationRepositoryContract $configurationRepository): ?ProviderConfigurationData
    {
        try {
            $configuration = $configurationRepository->configuration();
        } catch (OidcException) {
            $this->record('settings', 'failure', 'Issuer and client id are required (--issuer, --client-id or OIDC_ISSUER, OIDC_CLIENT_ID).');

            return null;
        }

        $this->record('settings', 'ok', "Issuer {$configuration->issuer}, client {$configuration->clientId}.");

        return $configuration;
    }

    private function checkDiscovery(DiscoveryService $discovery, ProviderConfigurationData $configuration): ?DiscoveryDocumentData
    {
        $discovery->forget($configuration);

        try {
            $discoveryDocument = $discovery->discover($configuration);
        } catch (OidcException $exception) {
            $this->record('discovery', 'failure', $exception->getMessage());

            return null;
        }

        $this->record('discovery', 'ok', 'Issuer matches; authorization code flow with PKCE S256 is available.');
        $this->record(
            'end session',
            $discoveryDocument->endSessionEndpoint === null ? 'warning' : 'ok',
            $discoveryDocument->endSessionEndpoint === null
                ? 'The IdP has no end_session_endpoint: logout ends the local session only.'
                : 'RP-initiated logout is available.',
        );

        return $discoveryDocument;
    }

    private function checkSigningKeys(IdentityProviderHttpService $identityProviderHttp, DiscoveryDocumentData $discoveryDocument): void
    {
        $allowedAlgorithms = array_intersect(JwtValidatorService::supportedAlgorithms(), $this->configuredStrings('oidc.id_token.algorithms'));
        $commonAlgorithms = array_intersect($allowedAlgorithms, $discoveryDocument->idTokenSigningAlgorithms);

        if ($commonAlgorithms === []) {
            $this->record('algorithms', 'failure', 'The IdP signs id_tokens with '.implode(', ', $discoveryDocument->idTokenSigningAlgorithms)
                .'; oidc.id_token.algorithms allows '.implode(', ', $allowedAlgorithms).'.');
        } else {
            $this->record('algorithms', 'ok', 'id_token signed with '.implode(', ', $commonAlgorithms).'.');
        }

        try {
            $publishedKeys = $identityProviderHttp->getJson($discoveryDocument->jwksUri)['keys'] ?? null;
        } catch (OidcException $exception) {
            $this->record('signing keys', 'failure', $exception->getMessage());

            return;
        }

        $signingKeys = array_filter(
            is_array($publishedKeys) ? $publishedKeys : [],
            fn (mixed $publishedKey): bool => is_array($publishedKey) && ($publishedKey['use'] ?? 'sig') === 'sig' && in_array($publishedKey['kty'] ?? null, ['RSA', 'EC'], true),
        );

        $this->record(
            'signing keys',
            $signingKeys === [] ? 'failure' : 'ok',
            $signingKeys === [] ? 'The JWKS has no RSA or EC signing key.' : count($signingKeys).' signing key(s) in the JWKS.',
        );
    }

    /**
     * Reports what the IdP advertises (DISC §3, BCL §2.1, FCL §3). Optional
     * metadata is never fatal: a missing capability is at most a warning.
     */
    private function checkCapabilities(DiscoveryDocumentData $discoveryDocument): void
    {
        $this->capabilities = [
            'frontchannel_logout_supported' => $discoveryDocument->isFrontChannelLogoutSupported,
            'frontchannel_logout_session_supported' => $discoveryDocument->isFrontChannelLogoutSessionSupported,
            'backchannel_logout_supported' => $discoveryDocument->isBackChannelLogoutSupported,
            'backchannel_logout_session_supported' => $discoveryDocument->isBackChannelLogoutSessionSupported,
            'acr_values_supported' => $discoveryDocument->acrValuesSupported,
            'claims_parameter_supported' => $discoveryDocument->isClaimsParameterSupported,
        ];

        if (! $discoveryDocument->isBackChannelLogoutSupported) {
            $this->record('back-channel logout', 'warning', 'The IdP does not advertise backchannel_logout_supported: a logout at the IdP may not end local sessions.');
        } elseif (! $discoveryDocument->isBackChannelLogoutSessionSupported) {
            $this->record('back-channel logout', 'warning', 'The IdP does not advertise backchannel_logout_session_supported: its logout tokens carry no sid, so each logout ends every session of the user.');
        } else {
            $this->record('back-channel logout', 'ok', 'The IdP sends back-channel logout tokens with sid.');
        }

        if ($this->laravel->make(SsoSettingsContract::class)->isFrontChannelLogoutEnabled()) {
            $isFrontChannelUsable = $discoveryDocument->isFrontChannelLogoutSupported && $discoveryDocument->isFrontChannelLogoutSessionSupported;

            $this->record(
                'front-channel support',
                $isFrontChannelUsable ? 'ok' : 'warning',
                $isFrontChannelUsable
                    ? 'The IdP supports front-channel logout with iss and sid.'
                    : 'oidc.frontchannel_logout.enabled is on but the IdP does not advertise frontchannel_logout_supported and frontchannel_logout_session_supported.',
            );
        }

        $requestedAcrValues = Config::get('oidc.mfa.request_acr_values');

        if (! is_string($requestedAcrValues) || $requestedAcrValues === '' || $discoveryDocument->acrValuesSupported === null) {
            return;
        }

        $unsupportedAcrValues = array_diff(explode(' ', $requestedAcrValues), $discoveryDocument->acrValuesSupported);

        $this->record(
            'acr values',
            $unsupportedAcrValues === [] ? 'ok' : 'warning',
            $unsupportedAcrValues === []
                ? 'The IdP advertises every requested acr value.'
                : 'oidc.mfa.request_acr_values asks for '.implode(', ', $unsupportedAcrValues).', which the IdP does not list in acr_values_supported.',
        );
    }

    private function checkClient(ProviderConfigurationData $configuration): void
    {
        $this->record(
            'client',
            $configuration->isPublicClient() ? 'warning' : 'ok',
            $configuration->isPublicClient()
                ? 'No client secret: the IdP client must be public (PKCE only).'
                : "Confidential client ({$configuration->tokenEndpointAuthMethod->value}).",
        );
    }

    private function checkRedirectUri(string $redirectUri): void
    {
        $scheme = parse_url($redirectUri, PHP_URL_SCHEME);
        $host = parse_url($redirectUri, PHP_URL_HOST);
        // parse_url() keeps the brackets around an IPv6 host.
        $isLocalHost = in_array($host, ['localhost', '127.0.0.1', '[::1]'], true) || (is_string($host) && str_ends_with($host, '.test'));

        if (! is_string($host) || ! in_array($scheme, ['http', 'https'], true)) {
            $this->record('redirect uri', 'failure', "[{$redirectUri}] is not an absolute URL. Set APP_URL or oidc.redirect_uri.");

            return;
        }

        if ($scheme === 'http' && ! $isLocalHost) {
            $this->record('redirect uri', 'warning', "[{$redirectUri}] uses plain http outside localhost; most IdPs refuse it.");

            return;
        }

        $this->record('redirect uri', 'ok', $redirectUri);
    }

    private function checkPostLogoutRedirectUri(?string $postLogoutRedirectUri): void
    {
        if ($postLogoutRedirectUri === null) {
            return;
        }

        if (! in_array(parse_url($postLogoutRedirectUri, PHP_URL_SCHEME), ['http', 'https'], true) || ! is_string(parse_url($postLogoutRedirectUri, PHP_URL_HOST))) {
            $this->record('post-logout uri', 'failure', "[{$postLogoutRedirectUri}] is not an absolute http or https URL. Correct oidc.post_logout_redirect_uri, or leave it empty for the package route.");
        }
    }

    /**
     * A group that reads the Laravel session without the package's check keeps a user signed in
     * after an IdP logout. Sanctum starts the session inside its own middleware for a SPA.
     */
    private function checkSessionMiddleware(): void
    {
        foreach (Route::getMiddlewareGroups() as $groupName => $middlewareGroup) {
            // A middleware can carry parameters after a colon.
            $middlewareNames = array_map(
                static fn (mixed $middleware): string => is_string($middleware) ? explode(':', $middleware, 2)[0] : '',
                is_array($middlewareGroup) ? $middlewareGroup : [],
            );

            if (array_intersect(self::SESSION_MIDDLEWARE, $middlewareNames) !== [] && ! in_array(EnsureOidcSessionIsActiveMiddleware::class, $middlewareNames, true)) {
                $this->record('session middleware', 'warning', "The middleware group [{$groupName}] uses the Laravel session without EnsureOidcSessionIsActiveMiddleware: a user the IdP signed out stays signed in there. Add it as the README describes under Back-channel logout.");
            }
        }
    }

    /** A session restored from the cookie has no SSO identity, so no logout token can match it. */
    private function checkRememberCookie(): void
    {
        if (Config::boolean('oidc.remember')) {
            $this->record('remember me', 'warning', 'oidc.remember is on: the IdP cannot end a session that the remember-me cookie restored, and a logout without sub leaves the cookie valid. Turn it off if an IdP logout must always sign the user out.');
        }
    }

    /**
     * A failed SSO login ends on `oidc.login_url`, and a new Laravel app has no
     * login page. Only a warning: the web server may serve the page itself.
     */
    private function checkLoginPage(): void
    {
        $loginPath = LandingPathService::fromConfig('oidc.login_url', '/login');

        try {
            // The app's host, for a login route bound to a domain; the path alone, for an app in a subdirectory.
            Route::getRoutes()->match(Request::create($loginPath, server: ['HTTP_HOST' => (string) parse_url(url('/'), PHP_URL_HOST)]));
        } catch (HttpExceptionInterface) {
            $this->record('login page', 'warning', "No GET route matches oidc.login_url [{$loginPath}]: a failed SSO login would end on a 404. Set it to the path of the app's login page.");

            return;
        }

        $this->record('login page', 'ok', "A failed SSO login returns to {$loginPath}.");
    }

    /**
     * Keep reporting the host time zone for existing JSON consumers.
     */
    private function checkTimezone(): void
    {
        $timezone = Config::string('app.timezone');

        if ($timezone === 'UTC') {
            $this->record('timezone', 'ok', 'app.timezone is UTC.');

            return;
        }

        $this->record('timezone', 'ok', "app.timezone is {$timezone}. OIDC tables use UTC.");
    }

    /**
     * Each callback consumes its `state` with an atomic add on the OIDC cache
     * store. The array store forgets it after every request, so outside the
     * app's tests the callback refuses every login with it; several app
     * servers need a store they share.
     */
    private function checkCacheStore(): void
    {
        $configuredStore = Config::get('oidc.cache.store');
        $storeName = is_string($configuredStore) && $configuredStore !== '' ? $configuredStore : Config::string('cache.default');

        $store = Cache::store($storeName)->getStore();

        if ($store instanceof ArrayStore) {
            // runningUnitTests() is APP_ENV=testing: a staging app with that env would pass the callback check too.
            app()->runningUnitTests()
                ? $this->record('cache store', 'warning', "Cache store [{$storeName}] uses the array driver, accepted only because APP_ENV is testing. Any deployed app needs a shared store (database, redis).")
                : $this->record('cache store', 'failure', "Cache store [{$storeName}] uses the array driver, which forgets each login state at once: every SSO callback is refused. Set oidc.cache.store to a shared store (database, redis).");

            return;
        }

        if ($store instanceof FileStore) {
            $this->record('cache store', 'warning', "Cache store [{$storeName}] uses the file driver, which each app server keeps on its own disk: with several servers a login state could be used once per server. Use a shared store (database, redis) there.");

            return;
        }

        $this->record('cache store', 'ok', "Cache store [{$storeName}]: each login state is consumed there once. With several app servers, use a store they share (database, redis).");
    }

    /**
     * In SSO-only mode at least one account must still be able to sign in
     * locally, or a broken IdP locks everyone out.
     */
    private function checkBreakGlass(BreakGlassPolicyContract $breakGlassPolicy, SsoSettingsContract $settings): void
    {
        if (! $settings->isSsoOnlyEnabled()) {
            return;
        }

        foreach (UserIdentity::userModel()::query()->cursor() as $user) {
            if ($user instanceof Authenticatable && $breakGlassPolicy->isBreakGlassAccount($user)) {
                $this->record('break-glass', 'ok', 'At least one break-glass account can still sign in with a password.');

                return;
            }
        }

        $this->record('break-glass', 'failure', 'SSO-only mode is on but no account qualifies as break-glass ('
            .implode(', ', $this->configuredStrings('oidc.break_glass.roles')).' with a confirmed second factor).');
    }

    /**
     * Front-channel logout is opt-in (OIDC Front-Channel Logout 1.0). When it is on, the IdP must append `iss` and `sid` to the
     * URI (FCL §2, `frontchannel_logout_session_required`), or the endpoint
     * refuses every call with 400.
     */
    private function checkFrontChannelLogout(): void
    {
        if (! $this->laravel->make(SsoSettingsContract::class)->isFrontChannelLogoutEnabled()) {
            return;
        }

        if (! $this->isFrontChannelLogoutReady()) {
            $this->record('front-channel logout', 'failure', 'oidc.frontchannel_logout.enabled is on but the oidc.frontchannel-logout route is not registered.');

            return;
        }

        $this->record('front-channel logout', 'ok', 'Register '.route('oidc.frontchannel-logout')
            .' as the front-channel logout URI with "front-channel logout session required" (frontchannel_logout_session_required), so the IdP sends iss and sid.');
    }

    private function isFrontChannelLogoutReady(): bool
    {
        return $this->laravel->make(SsoSettingsContract::class)->isFrontChannelLogoutEnabled() && Route::has('oidc.frontchannel-logout');
    }

    /**
     * @return array<string, string>
     */
    private function urisToRegister(ProviderConfigurationData $configuration): array
    {
        return array_filter([
            'redirect_uri' => $configuration->redirectUri,
            'post_logout_redirect_uri' => $configuration->postLogoutRedirectUri,
            'backchannel_logout_uri' => Route::has('oidc.backchannel-logout') ? route('oidc.backchannel-logout') : null,
            'frontchannel_logout_uri' => $this->isFrontChannelLogoutReady() ? route('oidc.frontchannel-logout') : null,
        ], fn (?string $uri): bool => $uri !== null);
    }

    /**
     * Sets or replaces the three keys in `.env`; other lines stay untouched.
     * Values with special characters are single-quoted, which phpdotenv reads
     * literally (no escapes, no `${...}` interpolation). A value containing a
     * single quote or a line break cannot be written that way and is refused.
     */
    private function writeEnvironment(): void
    {
        $environmentPath = $this->laravel->environmentFilePath();
        $contents = is_file($environmentPath) ? (string) file_get_contents($environmentPath) : '';
        $values = [
            'OIDC_ISSUER' => Config::string('oidc.issuer'),
            'OIDC_CLIENT_ID' => Config::string('oidc.client_id'),
            'OIDC_CLIENT_SECRET' => is_string(Config::get('oidc.client_secret')) ? Config::string('oidc.client_secret') : '',
        ];

        foreach ($values as $key => $value) {
            if (preg_match("/['\r\n]/", $value) === 1) {
                $this->record('env', 'failure', "{$key} contains a quote or a line break; write .env by hand.");

                return;
            }
        }

        foreach ($values as $key => $value) {
            $line = $key.'='.(preg_match('/^[\w.:\/-]*$/', $value) === 1 ? $value : "'{$value}'");
            $pattern = '/^'.$key.'=.*$/m';

            $contents = preg_match($pattern, $contents) === 1
                ? (string) preg_replace($pattern, str_replace(['\\', '$'], ['\\\\', '\\$'], $line), $contents)
                : rtrim($contents, "\n").($contents === '' ? '' : "\n").$line."\n";
        }

        file_put_contents($environmentPath, $contents);
        $this->record('env', 'ok', "Wrote OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET to {$environmentPath}. Turn SSO on in the application's settings.");
    }

    private function hasFailure(): bool
    {
        return in_array('failure', array_column($this->results, 'status'), true);
    }

    /**
     * @return list<string>
     */
    private function configuredStrings(string $key): array
    {
        return array_values(array_filter(Config::array($key, []), is_string(...)));
    }

    /**
     * @param  'ok'|'warning'|'failure'  $status
     */
    private function record(string $check, string $status, string $detail): void
    {
        $this->results[] = ['check' => $check, 'status' => $status, 'detail' => $detail];
    }

    /**
     * @param  array<string, string>  $urisToRegister
     */
    private function report(bool $hasFailure, array $urisToRegister): void
    {
        if ($this->option('json')) {
            $this->line(json_encode([
                'ok' => ! $hasFailure,
                'checks' => $this->results,
                'register_at_identity_provider' => $urisToRegister,
                'identity_provider_capabilities' => $this->capabilities,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

            return;
        }

        $this->table(['Check', 'Status', 'Detail'], array_map(
            fn (array $result): array => [$result['check'], strtoupper($result['status']), $result['detail']],
            $this->results,
        ));

        if ($urisToRegister !== []) {
            $this->newLine();
            $this->line('Register at the IdP:');

            foreach ($urisToRegister as $name => $uri) {
                $this->line("  {$name}: {$uri}");
            }
        }

        $hasFailure ? $this->error('The OIDC setup has failures.') : $this->info('The OIDC setup looks good.');
    }
}

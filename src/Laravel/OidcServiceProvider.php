<?php

declare(strict_types=1);

namespace Qiick\Oidc\Laravel;

use Illuminate\Auth\AuthManager;
use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Validated;
use Illuminate\Cache\CacheManager;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel as HttpKernelContract;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use Qiick\Oidc\Console\Commands\CheckOidcCommand;
use Qiick\Oidc\Console\Commands\ConfigureOidcCommand;
use Qiick\Oidc\Console\Commands\ImportLegacySubjectsCommand;
use Qiick\Oidc\Console\Commands\PruneLogoutRevocationsCommand;
use Qiick\Oidc\Contracts\BreakGlassPolicyContract;
use Qiick\Oidc\Contracts\ProviderConfigurationRepositoryContract;
use Qiick\Oidc\Contracts\RoleSynchronizationContract;
use Qiick\Oidc\Contracts\SecondFactorChallengeContract;
use Qiick\Oidc\Contracts\SsoSettingsContract;
use Qiick\Oidc\Contracts\UserClaimSynchronizationContract;
use Qiick\Oidc\Contracts\UserProvisioningContract;
use Qiick\Oidc\Enums\TokenEndpointAuthMethodEnum;
use Qiick\Oidc\Erasure\OidcEraser;
use Qiick\Oidc\Factories\OidcOutboundStackFactory;
use Qiick\Oidc\Http\Middleware\EnsureOidcSessionIsActiveMiddleware;
use Qiick\Oidc\Listeners\EnforceSsoOnlyListener;
use Qiick\Oidc\Listeners\PromotePendingIdentityListener;
use Qiick\Oidc\Listeners\RecordFortifySecondFactorListener;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Repositories\ConfigProviderConfigurationRepository;
use Qiick\Oidc\Repositories\ConfigSsoSettingsRepository;
use Qiick\Oidc\Services\AuthorizationCodeExchangeService;
use Qiick\Oidc\Services\AuthorizationCodeFlowService;
use Qiick\Oidc\Services\BackChannelLogoutService;
use Qiick\Oidc\Services\DiscoveryService;
use Qiick\Oidc\Services\EloquentUserProvisioningService;
use Qiick\Oidc\Services\FortifySecondFactorChallengeService;
use Qiick\Oidc\Services\IdentityProviderBackoffService;
use Qiick\Oidc\Services\IdentityProviderHttpService;
use Qiick\Oidc\Services\IdentitySessionService;
use Qiick\Oidc\Services\IdTokenValidatorService;
use Qiick\Oidc\Services\JwksService;
use Qiick\Oidc\Services\JwtValidatorService;
use Qiick\Oidc\Services\LandingPathService;
use Qiick\Oidc\Services\MultiFactorClaimService;
use Qiick\Oidc\Services\NullUserClaimSynchronizationService;
use Qiick\Oidc\Services\OidcLoginService;
use Qiick\Oidc\Services\RoleBreakGlassPolicyService;
use Qiick\Oidc\Services\RoleMappingService;
use Qiick\Oidc\Services\SessionRevocationService;
use Qiick\Oidc\Services\SpatieRoleSynchronizationService;
use Qiick\Oidc\Services\SsoLoginAuthorizationService;
use Qiick\Oidc\Services\SsoOnlyEloquentUserProviderService;
use Qiick\Oidc\Services\SsoOnlyModeService;
use Qiick\Oidc\Services\UserinfoService;
use Qiick\Oidc\Services\UserLinkingService;
use Qiick\Outbound\Ssrf\DnsHostResolver;
use Throwable;

/**
 * Registers the package in a Laravel app. Auto-discovered through
 * `extra.laravel.providers` in composer.json.
 *
 * Services are bound, not shared, so each resolution reads the current config
 * (an app can change the OIDC settings at runtime from its settings UI).
 *
 * IdP HTTP SSRF / pinning / timeouts are built by {@see OidcOutboundStackFactory}
 * privately, so alphabetical package discovery cannot let outbound rebind them.
 * Tests swap DNS through {@see OidcOutboundStackFactory::HostResolverBinding}.
 *
 * An app that keeps OIDC settings in its database binds its own
 * ProviderConfigurationRepositoryContract after this provider.
 */
final class OidcServiceProvider extends ServiceProvider
{
    /** The host framework's class. Only its name is needed, so the package does not require illuminate/session. */
    private const string SESSION_START_MIDDLEWARE = 'Illuminate\Session\Middleware\StartSession';

    public function register(): void
    {
        $this->mergeConfigDefaults();

        $this->app->bind(ProviderConfigurationRepositoryContract::class, ConfigProviderConfigurationRepository::class);
        $this->app->bind(SsoSettingsContract::class, ConfigSsoSettingsRepository::class);

        $this->registerIdentityProviderClients();
        $this->registerLogin();
        $this->registerSsoOnlyMode();
        $this->registerUserProvider();
        $this->registerLogout();
        $this->registerErasure();
    }

    /**
     * Calls to the IdP: the pinned HTTP stack, discovery, JWKS, token validation and the code flow.
     */
    private function registerIdentityProviderClients(): void
    {
        $this->app->bind(OidcOutboundStackFactory::HostResolverBinding, DnsHostResolver::class);

        $this->app->bind(OidcOutboundStackFactory::class, fn (Application $app): OidcOutboundStackFactory => new OidcOutboundStackFactory(
            http: $app->make(HttpFactory::class),
            config: $this->config($app),
            hostResolver: $app->make(OidcOutboundStackFactory::HostResolverBinding),
        ));

        $this->app->bind(IdentityProviderHttpService::class, function (Application $app): IdentityProviderHttpService {
            $stack = $app->make(OidcOutboundStackFactory::class)->make();

            return new IdentityProviderHttpService(
                pinnedHttp: $stack->pinnedHttp,
                urlGuardOptions: $stack->urlGuardOptions,
                timeoutSeconds: $this->config($app)->integer('oidc.http.timeout_seconds'),
                connectTimeoutSeconds: $this->config($app)->integer('oidc.http.connect_timeout_seconds'),
                maxResponseBytes: max(1, $this->config($app)->integer('oidc.http.max_response_bytes')),
            );
        });

        $this->app->bind(IdentityProviderBackoffService::class, fn (Application $app): IdentityProviderBackoffService => new IdentityProviderBackoffService(
            cache: $this->cacheStore($app),
            maximumPauseSeconds: $this->config($app)->integer('oidc.cache.jwks_refetch_cooldown_seconds'),
        ));

        $this->app->bind(DiscoveryService::class, function (Application $app): DiscoveryService {
            $stack = $app->make(OidcOutboundStackFactory::class)->make();

            return new DiscoveryService(
                identityProviderHttp: $app->make(IdentityProviderHttpService::class),
                remoteUrlGuard: $stack->remoteUrlGuard,
                urlGuardOptions: $stack->urlGuardOptions,
                cache: $this->cacheStore($app),
                backoff: $app->make(IdentityProviderBackoffService::class),
                cacheSeconds: $this->config($app)->integer('oidc.cache.discovery_ttl_seconds'),
                discoveryBase: $this->optionalString($app, 'oidc.http.discovery_base'),
                serverOrigin: $this->optionalString($app, 'oidc.http.server_origin'),
            );
        });

        $this->app->bind(JwksService::class, fn (Application $app): JwksService => new JwksService(
            identityProviderHttp: $app->make(IdentityProviderHttpService::class),
            cache: $this->cacheStore($app),
            cacheSeconds: $this->config($app)->integer('oidc.cache.jwks_ttl_seconds'),
            refetchCooldownSeconds: $this->config($app)->integer('oidc.cache.jwks_refetch_cooldown_seconds'),
            backoff: $app->make(IdentityProviderBackoffService::class),
        ));

        $this->app->bind(JwtValidatorService::class, fn (Application $app): JwtValidatorService => new JwtValidatorService(
            jwks: $app->make(JwksService::class),
            allowedAlgorithms: $this->stringList($app, 'oidc.id_token.algorithms'),
            leewaySeconds: $this->leewaySeconds($app),
            trustedAudiences: $this->stringList($app, 'oidc.id_token.trusted_audiences'),
        ));

        $this->app->bind(AuthorizationCodeExchangeService::class, fn (Application $app): AuthorizationCodeExchangeService => new AuthorizationCodeExchangeService(
            discovery: $app->make(DiscoveryService::class),
            identityProviderHttp: $app->make(IdentityProviderHttpService::class),
            idTokenValidator: $app->make(IdTokenValidatorService::class),
            userinfo: $app->make(UserinfoService::class),
            shouldFetchUserinfo: $this->config($app)->boolean('oidc.userinfo', true),
        ));

        $this->app->bind(AuthorizationCodeFlowService::class, fn (Application $app): AuthorizationCodeFlowService => new AuthorizationCodeFlowService(
            configurationRepository: $app->make(ProviderConfigurationRepositoryContract::class),
            discovery: $app->make(DiscoveryService::class),
            codeExchange: $app->make(AuthorizationCodeExchangeService::class),
            leewaySeconds: $this->leewaySeconds($app),
            isRequestedAcrRequired: $this->config($app)->boolean('oidc.mfa.require_requested_acr', false),
            cache: $this->cacheStore($app),
            isArrayCacheAllowed: $app->runningUnitTests(),
        ));
    }

    /**
     * Linking, provisioning, role mapping and the second factor of an SSO login.
     */
    private function registerLogin(): void
    {
        $this->app->bind(UserProvisioningContract::class, EloquentUserProvisioningService::class);

        $this->app->bind(UserLinkingService::class, fn (Application $app): UserLinkingService => new UserLinkingService(
            userProvisioning: $app->make(UserProvisioningContract::class),
            events: $app->make(Dispatcher::class),
            isAutoLinkEnabled: $app->make(SsoSettingsContract::class)->isAutoLinkEnabled(),
            isJitEnabled: $app->make(SsoSettingsContract::class)->isUserProvisioningEnabled(),
            isVerifiedEmailRequired: $this->config($app)->boolean('oidc.require_verified_email', true),
            allowedDomains: array_map(mb_strtolower(...), $this->stringList($app, 'oidc.allowed_domains')),
            emailColumn: $this->optionalString($app, 'oidc.users.email_column') ?? 'email',
            activeColumn: $this->optionalString($app, 'oidc.users.active_column'),
        ));

        $this->app->bind(RoleSynchronizationContract::class, SpatieRoleSynchronizationService::class);

        $this->app->bind(UserClaimSynchronizationContract::class, NullUserClaimSynchronizationService::class);

        $this->app->bind(RoleMappingService::class, fn (Application $app): RoleMappingService => new RoleMappingService(
            roleSynchronization: $app->make(RoleSynchronizationContract::class),
            isEnabled: $this->config($app)->boolean('oidc.roles.enabled'),
            claimPath: $this->optionalString($app, 'oidc.roles.claim') ?? 'orgs',
            organisation: $this->optionalString($app, 'oidc.roles.organisation'),
            roleMap: $this->roleMap($app),
            // Break-glass roles stay local: an IdP that could grant one could open SSO-only mode.
            forbiddenRoles: [...$this->stringList($app, 'oidc.roles.forbidden'), ...$this->stringList($app, 'oidc.break_glass.roles')],
        ));

        $this->app->bind(SecondFactorChallengeContract::class, fn (Application $app): SecondFactorChallengeContract => new FortifySecondFactorChallengeService(
            isRequiredByDefault: $this->config($app)->boolean('oidc.mfa.required'),
        ));

        $this->app->bind(MultiFactorClaimService::class, fn (Application $app): MultiFactorClaimService => new MultiFactorClaimService(
            acceptedAmrValues: $this->stringList($app, 'oidc.mfa.amr_values'),
            acceptedAcrValues: $this->stringList($app, 'oidc.mfa.acr_values'),
            isProviderTrusted: $this->config($app)->boolean('oidc.mfa.trust_provider', false),
        ));

        $this->app->bind(OidcLoginService::class, fn (Application $app): OidcLoginService => new OidcLoginService(
            userLinking: $app->make(UserLinkingService::class),
            roleMapping: $app->make(RoleMappingService::class),
            userClaimSynchronization: $app->make(UserClaimSynchronizationContract::class),
            multiFactorClaims: $app->make(MultiFactorClaimService::class),
            secondFactorChallenge: $app->make(SecondFactorChallengeContract::class),
            identitySession: $app->make(IdentitySessionService::class),
            authorizations: $app->make(SsoLoginAuthorizationService::class),
            auth: $app->make(AuthFactory::class),
            events: $app->make(Dispatcher::class),
            guardName: $this->optionalString($app, 'auth.defaults.guard') ?? 'web',
        ));

        // Per request (F4): the proof of an SSO login must never outlive it.
        $this->app->scoped(SsoLoginAuthorizationService::class);

        $this->app->bind(RecordFortifySecondFactorListener::class, fn (Application $app): RecordFortifySecondFactorListener => new RecordFortifySecondFactorListener(
            authorizations: $app->make(SsoLoginAuthorizationService::class),
            fortifyGuard: $this->optionalString($app, 'fortify.guard') ?? 'web',
        ));
    }

    /**
     * SSO-only mode and the break-glass accounts that may still use a password.
     */
    private function registerSsoOnlyMode(): void
    {
        $this->app->bind(BreakGlassPolicyContract::class, fn (Application $app): BreakGlassPolicyContract => new RoleBreakGlassPolicyService(
            roles: $this->stringList($app, 'oidc.break_glass.roles'),
            isTwoFactorRequired: $this->config($app)->boolean('oidc.break_glass.require_two_factor', true),
        ));

        $this->app->bind(SsoOnlyModeService::class, fn (Application $app): SsoOnlyModeService => new SsoOnlyModeService(
            configurationRepository: $app->make(ProviderConfigurationRepositoryContract::class),
            breakGlassPolicy: $app->make(BreakGlassPolicyContract::class),
            isOnlyModeConfigured: $this->isSsoOnlyEnabledOrUnreadable($app),
            buttonLabel: $this->optionalString($app, 'oidc.button_label'),
            breakGlassQueryParameter: $this->optionalString($app, 'oidc.break_glass.query_parameter') ?? 'local',
        ));
    }

    /**
     * Before any app code can ask for a guard, so an app that registers its own `eloquent` provider replaces this one.
     */
    private function registerUserProvider(): void
    {
        $this->callAfterResolving('auth', static function (AuthManager $auth): void {
            $auth->provider('eloquent', static function (Application $app, array $config): SsoOnlyEloquentUserProviderService {
                /** @var array{model: class-string<Authenticatable&Model>} $config */
                return new SsoOnlyEloquentUserProviderService(
                    $app->make('hash'),
                    $config['model'],
                    static fn (): SsoOnlyModeService => app(SsoOnlyModeService::class),
                );
            });
        });
    }

    /** A settings outage keeps SSO-only mode on: see {@see SsoSettingsContract}. */
    private function isSsoOnlyEnabledOrUnreadable(Application $app): bool
    {
        try {
            return $app->make(SsoSettingsContract::class)->isSsoOnlyEnabled();
        } catch (Throwable) {
            return true;
        }
    }

    /**
     * Session revocation and the back-channel logout that feeds it.
     */
    private function registerLogout(): void
    {
        $this->app->bind(SessionRevocationService::class, fn (Application $app): SessionRevocationService => new SessionRevocationService(
            cache: $this->cacheStore($app),
            revocationSeconds: OidcLogoutRevocation::maximumConfiguredLifetimeSeconds(),
            events: $app->make(Dispatcher::class),
            leewaySeconds: $this->leewaySeconds($app),
        ));

        $this->app->bind(BackChannelLogoutService::class, fn (Application $app): BackChannelLogoutService => new BackChannelLogoutService(
            configurationRepository: $app->make(ProviderConfigurationRepositoryContract::class),
            discovery: $app->make(DiscoveryService::class),
            jwtValidator: $app->make(JwtValidatorService::class),
            sessionRevocation: $app->make(SessionRevocationService::class),
        ));
    }

    /**
     * The personal-data eraser the product's erasure orchestrator calls.
     */
    private function registerErasure(): void
    {
        $this->app->bind(OidcEraser::class, fn (Application $app): OidcEraser => new OidcEraser(
            cache: $this->cacheStore($app),
            events: $app->make(Dispatcher::class),
            cacheStoreName: $this->optionalString($app, 'oidc.cache.store') ?? $app->make(CacheManager::class)->getDefaultDriver(),
        ));
    }

    /**
     * Laravel's mergeConfigFrom() fills only top-level keys, so an app that
     * published config/oidc.php before a nested key existed (for example
     * `http.connect_timeout_seconds` or `mfa.max_age`) would read null for it. The
     * package defaults are merged into nested arrays too, so every key always
     * has a value. Lists (scopes, algorithms, role maps) are the app's own
     * choice and are never merged with the defaults.
     */
    private function mergeConfigDefaults(): void
    {
        $config = $this->config($this->app);
        $configured = $config->get('oidc', []);

        if (is_array($configured)) {
            self::refuseRemovedKeys($configured);
            $config->set('oidc', $this->withDefaults($this->configurationDefaults(), $configured));
        }
    }

    /**
     * Config keys renamed or removed before 1.0 are no longer read. A config
     * that still sets one stops the boot, because ignoring it could silently
     * turn a security setting off (`only => true` would leave SSO-only mode off).
     *
     * Public for {@see FakeIdentityProvider::fake()}, whose overrides refuse
     * the removed names too.
     *
     * @internal
     *
     * @param  array<array-key, mixed>  $configured  the `oidc` section
     *
     * @throws InvalidArgumentException when a config still sets a key removed in 1.0
     */
    public static function refuseRemovedKeys(array $configured): void
    {
        if (Arr::has($configured, 'remember')) {
            throw new InvalidArgumentException('oidc.remember was removed: an SSO login never sets the remember-me cookie. Delete the key from config/oidc.php (see UPGRADING.md).');
        }

        // Renamed during the betas and removed in 1.0, previous name => current
        // name under `oidc.`; UPGRADING.md lists them.
        $removedKeys = [
            'jit' => 'provision_users',
            'only' => 'sso_only',
            'roles.organization' => 'roles.organisation',
            'id_token.leeway' => 'id_token.leeway_seconds',
            'cache.discovery_ttl' => 'cache.discovery_ttl_seconds',
            'cache.jwks_ttl' => 'cache.jwks_ttl_seconds',
            'cache.jwks_refetch_cooldown' => 'cache.jwks_refetch_cooldown_seconds',
            'http.timeout' => 'http.timeout_seconds',
            'http.connect_timeout' => 'http.connect_timeout_seconds',
            'backchannel_logout.revocation_ttl' => 'backchannel_logout.revocation_ttl_seconds',
            'backchannel_logout.rate_limit' => 'backchannel_logout.rejected_requests_per_minute',
        ];

        foreach ($removedKeys as $removedKey => $currentKey) {
            if (Arr::has($configured, $removedKey)) {
                throw new InvalidArgumentException("oidc.{$removedKey} was renamed to oidc.{$currentKey}; rename it in config/oidc.php (see UPGRADING.md).");
            }
        }
    }

    /** @return array<string, mixed> */
    private function configurationDefaults(): array
    {
        /** @var array<string, mixed> $defaults */
        $defaults = require __DIR__.'/../../config/oidc.php';

        return $defaults;
    }

    /**
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $configured
     * @return array<array-key, mixed>
     */
    private function withDefaults(array $defaults, array $configured): array
    {
        foreach ($defaults as $key => $defaultValue) {
            if (! array_key_exists($key, $configured)) {
                $configured[$key] = $defaultValue;
            } elseif (is_array($defaultValue) && ! array_is_list($defaultValue) && is_array($configured[$key])) {
                $configured[$key] = $this->withDefaults($defaultValue, $configured[$key]);
            }
        }

        return $configured;
    }

    public function boot(): void
    {
        $config = $this->config($this->app);
        $this->validateConfiguration($this->configurationDefaults(), $config->array('oidc'), 'oidc');

        if ($config->boolean('oidc.enabled') && ($hostProblem = self::hostConfigurationProblem()) !== null) {
            throw new InvalidArgumentException($hostProblem);
        }

        // Fails the deploy when the shipped config turns SSO on. A product setting is never read
        // at boot (its store may not exist yet): oidc:configure runs the same check, and
        // SessionRevocationService treats an uncovered session as revoked.
        if ($config->boolean('oidc.enabled') && ! OidcLogoutRevocation::isSessionLifetimeCovered()) {
            throw new InvalidArgumentException(sprintf(
                'session.lifetime exceeds oidc.backchannel_logout.max_retention_seconds (%d minutes versus %d seconds). Lower session.lifetime or raise the revocation retention ceiling.',
                OidcLogoutRevocation::sessionLifetimeMinutes(),
                OidcLogoutRevocation::maximumRetentionSeconds(),
            ));
        }

        // Octane shares the event dispatcher across requests. Resolve listeners
        // from the active sandbox so they see the guard and proof of this login.
        $events = $this->app->make(Dispatcher::class);
        $events->listen(Login::class, static fn (Login $event) => app(PromotePendingIdentityListener::class)->handle($event));
        $events->listen(RecordFortifySecondFactorListener::FORTIFY_EVENT, static function (object $event): void {
            /** @var object{user: Authenticatable} $event */
            app(RecordFortifySecondFactorListener::class)->handle($event);
        });
        $events->listen(Attempting::class, static fn (Attempting $event) => app(EnforceSsoOnlyListener::class)->guardPasswordCheck($event->guard));
        $events->listen(Validated::class, static fn (Validated $event) => app(EnforceSsoOnlyListener::class)->handle($event));

        // Fortify checks the password here before it starts a two-factor challenge, without Auth::attempt().
        $this->app->beforeResolving(EnforceSsoOnlyListener::FORTIFY_PASSWORD_CHECK, static function (): void {
            app(EnforceSsoOnlyListener::class)->guardPasswordCheck(Config::get('fortify.guard'));
        });

        if ($config->boolean('oidc.migrations.load')) {
            $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
        }

        $this->registerSessionMiddleware();
        $this->registerRoutes();

        if ($this->app->runningInConsole()) {
            $this->registerConsole($config->boolean('oidc.backchannel_logout.schedule'));
        }
    }

    /**
     * Ends a session the IdP logged out before any other middleware can see its user.
     */
    private function registerSessionMiddleware(): void
    {
        $httpKernel = $this->app->make(HttpKernelContract::class);

        if ($httpKernel instanceof HttpKernel) {
            // Through the kernel, not the router: the kernel re-syncs its groups onto the router.
            // Right after `StartSession` is the first place with a session to inspect. The place in the
            // group counts for middleware the priority list does not name.
            /** @var array<string, array<int, string>> $middlewareGroups Laravel 12 declares a plain array */
            $middlewareGroups = $httpKernel->getMiddlewareGroups();
            $sessionPosition = array_search(self::SESSION_START_MIDDLEWARE, $middlewareGroups['web'] ?? [], true);

            if (is_int($sessionPosition) && ! in_array(EnsureOidcSessionIsActiveMiddleware::class, $middlewareGroups['web'], true)) {
                array_splice($middlewareGroups['web'], $sessionPosition + 1, 0, EnsureOidcSessionIsActiveMiddleware::class);
                $httpKernel->setMiddlewareGroups($middlewareGroups);
            }

            // Does nothing when the group has the check already.
            $httpKernel->appendMiddlewareToGroup('web', EnsureOidcSessionIsActiveMiddleware::class);

            // The priority list reorders the group, so the check needs the same place there. A custom
            // list without `StartSession` keeps it before `auth`.
            in_array(self::SESSION_START_MIDDLEWARE, $httpKernel->getMiddlewarePriority(), true)
                ? $httpKernel->addToMiddlewarePriorityAfter(self::SESSION_START_MIDDLEWARE, EnsureOidcSessionIsActiveMiddleware::class)
                : $httpKernel->addToMiddlewarePriorityBefore(AuthenticatesRequests::class, EnsureOidcSessionIsActiveMiddleware::class);

            // An app provider that boots later can insert its own middleware at the same place, in
            // front of the check. The router sorts after this event, so the check moves back.
            Route::matched(static function (): void {
                $router = app('router');
                $priority = array_values(array_filter($router->middlewarePriority, fn (mixed $middleware): bool => $middleware !== EnsureOidcSessionIsActiveMiddleware::class));
                $sessionPosition = array_search(self::SESSION_START_MIDDLEWARE, $priority, true);

                if ($sessionPosition !== false) {
                    array_splice($priority, $sessionPosition + 1, 0, EnsureOidcSessionIsActiveMiddleware::class);
                    $router->middlewarePriority = $priority;
                }
            });
        }
    }

    private function registerRoutes(): void
    {
        if ($this->config($this->app)->boolean('oidc.routes.enabled', true) && ! $this->app->routesAreCached()) {
            Route::prefix($this->optionalString($this->app, 'oidc.routes.prefix') ?? 'auth/oidc')
                ->group(__DIR__.'/../../routes/oidc.php');
        }
    }

    /**
     * The first removed key or host setting the package cannot work with. The boot throws it when
     * the config turns SSO on; `oidc:check` reports it in every state, before someone turns SSO on.
     *
     * @internal
     */
    public static function hostConfigurationProblem(): ?string
    {
        try {
            // The boot cannot see a removed key that the app sets later.
            self::refuseRemovedKeys(Config::array('oidc'));
            OidcLogoutRevocation::sessionLifetimeMinutes();
        } catch (InvalidArgumentException $exception) {
            return $exception->getMessage();
        }

        $configuredStore = Config::get('oidc.cache.store');
        $isOwnStore = is_string($configuredStore) && trim($configuredStore) !== '';
        $storeName = $isOwnStore ? trim($configuredStore) : Config::get('cache.default');

        // Laravel builds the `null` store without an entry in cache.stores.
        return is_string($storeName) && ($storeName === 'null' || is_array(Config::get("cache.stores.{$storeName}")))
            ? null
            : ($isOwnStore ? 'oidc.cache.store' : 'cache.default').' must name a store that config/cache.php defines.';
    }

    /**
     * Publishing, the commands and the hourly revocation pruning when it is on.
     */
    private function registerConsole(bool $shouldSchedulePruning): void
    {
        $this->publishes([
            __DIR__.'/../../config/oidc.php' => config_path('oidc.php'),
        ], 'oidc-config');

        $this->commands([
            CheckOidcCommand::class,
            ConfigureOidcCommand::class,
            ImportLegacySubjectsCommand::class,
            PruneLogoutRevocationsCommand::class,
        ]);

        if ($shouldSchedulePruning) {
            $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
                $schedule->command('oidc:prune-logout-revocations')
                    // Also while SSO is off: the rows hold personal data and must not outlive their expiry.
                    // An app that never migrated the table has nothing to prune.
                    ->when(static fn (): bool => Schema::hasTable((new OidcLogoutRevocation)->getTable()))
                    ->hourly()
                    ->onOneServer()
                    ->withoutOverlapping();
            });
        }

        // Not publishesMigrations(): it dates the copies anew, and `migrate` would then run the
        // tables an installed app already has under the package's names a second time.
        $migrationFiles = glob(__DIR__.'/../../database/migrations/*.php') ?: [];
        $this->publishes(array_combine($migrationFiles, array_map(
            fn (string $migrationFile): string => database_path('migrations/'.basename($migrationFile)),
            $migrationFiles,
        )), 'oidc-migrations');
    }

    /**
     * Validate the published config after defaults are filled. Read the shipped
     * types from the config file itself, then check constraints specific to OIDC.
     * Exception messages name the key without exposing a configured value.
     *
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $configured
     *
     * @throws InvalidArgumentException when a configured value is invalid
     */
    private function validateConfiguration(array $defaults, array $configured, string $prefix): void
    {
        if (array_filter(array_keys($configured), is_int(...)) !== []) {
            throw new InvalidArgumentException("{$prefix} must be an array of named settings.");
        }

        foreach ($defaults as $name => $defaultValue) {
            $key = $prefix.'.'.$name;
            $value = $configured[$name] ?? null;

            if (is_array($defaultValue) && ! array_is_list($defaultValue)) {
                if (! is_array($value)) {
                    throw new InvalidArgumentException("{$key} must be an array of named settings.");
                }

                $this->validateConfiguration($defaultValue, $value, $key);
            } else {
                $this->validateConfigurationValue($key, $defaultValue, $value);
            }
        }
    }

    private function validateConfigurationValue(string $key, mixed $defaultValue, mixed $value): void
    {
        [$isValid, $expected] = match ($key) {
            'oidc.issuer', 'oidc.client_id', 'oidc.client_secret', 'oidc.button_label',
            'oidc.http.discovery_base', 'oidc.http.server_origin', 'oidc.break_glass.query_parameter',
            'oidc.roles.claim', 'oidc.routes.prefix', 'oidc.users.email_column' => [
                $value === null || is_string($value), 'a string or null',
            ],
            'oidc.mfa.max_age' => [
                $value === null || (is_string($value) && trim($value) === '')
                    || ((is_int($value) || is_string($value)) && filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]) !== false),
                'a non-negative integer, an integer string, a blank string or null',
            ],
            'oidc.backchannel_logout.revocation_ttl_seconds', 'oidc.backchannel_logout.rejected_requests_per_minute' => [
                $value === null || (is_int($value) && $value >= 0), 'a non-negative integer or null',
            ],
            'oidc.backchannel_logout.max_retention_seconds', 'oidc.http.max_response_bytes' => [
                is_int($value) && $value > 0, 'a positive integer',
            ],
            'oidc.home', 'oidc.login_url', 'oidc.logout.redirect_to' => [
                LandingPathService::isLocalPath($value), 'a path on this application that starts with a single slash, such as /dashboard',
            ],
            'oidc.id_token.leeway_seconds' => [
                is_int($value) && $value >= 0 && $value <= JwtValidatorService::MAX_LEEWAY_SECONDS,
                'an integer from 0 to '.JwtValidatorService::MAX_LEEWAY_SECONDS,
            ],
            'oidc.token_endpoint_auth_method' => [
                is_string($value) && TokenEndpointAuthMethodEnum::tryFrom(trim($value)) !== null,
                'client_secret_basic or client_secret_post',
            ],
            'oidc.id_token.algorithms' => [
                $this->isStringList($value) && $value !== [] && array_diff($value, JwtValidatorService::supportedAlgorithms()) === [],
                'a non-empty list of supported signing algorithms',
            ],
            'oidc.roles.map' => [$this->isValidRoleMap($value), 'a map of IdP role names to strings or lists of strings'],
            default => match (true) {
                is_bool($defaultValue) => [is_bool($value), 'a boolean'],
                is_int($defaultValue) => [is_int($value) && $value >= 0, 'a non-negative integer'],
                is_array($defaultValue) => [$this->isStringList($value), 'a list of strings'],
                $defaultValue === null => [$value === null || is_string($value), 'a string or null'],
                default => [is_string($value), 'a string'],
            },
        };

        if (! $isValid) {
            throw new InvalidArgumentException("{$key} must be {$expected}.");
        }
    }

    /** @phpstan-assert-if-true list<string> $value */
    private function isStringList(mixed $value): bool
    {
        return is_array($value) && array_is_list($value) && array_filter($value, is_string(...)) === $value;
    }

    private function isValidRoleMap(mixed $value): bool
    {
        if (! is_array($value)) {
            return false;
        }

        foreach ($value as $identityProviderRole => $localRoles) {
            // PHP turns the key '1001' into an integer. Key 0 is a value without its `role =>`.
            if ($identityProviderRole === 0 || (! is_string($localRoles) && ! $this->isStringList($localRoles))) {
                return false;
            }
        }

        return true;
    }

    /**
     * `oidc.roles.map` with every value normalised to a list of role names.
     *
     * @return array<array-key, list<string>>
     */
    private function roleMap(Application $app): array
    {
        $roleMap = [];

        foreach ($this->config($app)->array('oidc.roles.map', []) as $identityProviderRole => $appRoles) {
            $appRoleList = array_values(array_filter(is_array($appRoles) ? $appRoles : [$appRoles], is_string(...)));

            if ($identityProviderRole !== 0 && $appRoleList !== []) {
                $roleMap[$identityProviderRole] = $appRoleList;
            }
        }

        return $roleMap;
    }

    private function config(Application $app): ConfigRepository
    {
        return $app->make(ConfigRepository::class);
    }

    /** The boot check cannot see a value the app sets later, so the maximum is applied here too. */
    private function leewaySeconds(Application $app): int
    {
        return min(JwtValidatorService::MAX_LEEWAY_SECONDS, $this->config($app)->integer('oidc.id_token.leeway_seconds'));
    }

    private function cacheStore(Application $app): CacheRepository
    {
        $storeName = $this->optionalString($app, 'oidc.cache.store');

        return $app->make(CacheManager::class)->store($storeName);
    }

    private function optionalString(Application $app, string $key): ?string
    {
        $value = $this->config($app)->get($key);

        return is_string($value) && trim($value) !== '' ? trim($value) : null;
    }

    /**
     * @return list<string>
     */
    private function stringList(Application $app, string $key): array
    {
        return array_values(array_filter($this->config($app)->array($key, []), is_string(...)));
    }
}

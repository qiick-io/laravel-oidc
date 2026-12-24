<?php

declare(strict_types=1);

namespace Qiick\Oidc\Models;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\MassPrunable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;
use Qiick\Oidc\Models\Concerns\GuardsIdByDefaultTrait;
use Qiick\Oidc\Models\Concerns\StoresUtcDatesTrait;

/**
 * One validated OIDC logout revocation (back-channel or front-channel).
 *
 * Rows are never exposed outside the package: no public_id. The unique
 * (issuer, jti) key is the durable BCL replay check; the cache only
 * accelerates reads.
 *
 * @property int $id
 * @property string $issuer
 * @property string|null $sid
 * @property string|null $sub
 * @property string|null $jti
 * @property string|null $replay_key
 * @property string $channel
 * @property CarbonImmutable $received_at
 * @property CarbonImmutable $expires_at
 * @property array<string, mixed>|null $metadata
 * @property CarbonImmutable|null $created_at
 * @property CarbonImmutable|null $updated_at
 */
class OidcLogoutRevocation extends Model
{
    use GuardsIdByDefaultTrait;
    use MassPrunable;
    use StoresUtcDatesTrait;

    protected $table = 'oidc_logout_revocations';

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'received_at' => 'immutable_datetime',
            'expires_at' => 'immutable_datetime',
            'metadata' => 'array',
            'created_at' => 'immutable_datetime',
            'updated_at' => 'immutable_datetime',
        ];
    }

    /**
     * The subject's revocations at an issuer whose session ID no other subject
     * claims: they corroborate that the SID belongs to this person. A SID that
     * two subjects claim cannot be attributed to either.
     *
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeCorroboratingSessionsOf(Builder $query, string $issuer, string $subject): Builder
    {
        return $query->where('issuer', $issuer)
            ->where('sub', $subject)
            ->whereNotIn('sid', self::query()->where('issuer', $issuer)->where('sub', '<>', $subject)->whereNotNull('sid')->select('sid'));
    }

    /**
     * The revocations attributable to one person: the subject's own rows at the
     * issuer, and the subject-less (front-channel) rows whose SID the subject
     * corroborates. The eraser removes this set; the exporter discloses only the
     * subject's own rows, because the inference can change once a competing
     * subject's rows are erased.
     *
     * @param  Builder<self>  $query
     * @return Builder<self>
     */
    public function scopeAttributableTo(Builder $query, string $issuer, string $subject): Builder
    {
        return $query->where('issuer', $issuer)->where(function (Builder $query) use ($issuer, $subject): void {
            $query->where('sub', $subject)->orWhere(function (Builder $query) use ($issuer, $subject): void {
                $query->whereNull('sub')->whereIn(
                    'sid',
                    self::query()->corroboratingSessionsOf($issuer, $subject)->whereNotNull('sid')->select('sid'),
                );
            });
        });
    }

    /**
     * Rows past their write-time expires_at (and older than the max of the
     * configured lifetimes) can no longer revoke a live session or be replayed.
     *
     * @return Builder<static>
     */
    public function prunable(): Builder
    {
        $now = Date::now('UTC');

        return static::query()
            ->where('expires_at', '<', $now)
            ->where('received_at', '<', $now->avoidMutation()->subSeconds(self::maximumConfiguredLifetimeSeconds()));
    }

    /**
     * Larger of `oidc.backchannel_logout.revocation_ttl_seconds` and the host's session
     * lifetime, subject to the configured ceiling for the revocation ledger.
     */
    public static function maximumConfiguredLifetimeSeconds(): int
    {
        $maximumRetentionSeconds = self::maximumRetentionSeconds();
        $sessionLifetimeMinutes = min(self::sessionLifetimeMinutes(), intdiv($maximumRetentionSeconds, 60));
        $sessionLifetimeSeconds = $sessionLifetimeMinutes * 60;
        $configuredSeconds = Config::get('oidc.backchannel_logout.revocation_ttl_seconds');

        return min($maximumRetentionSeconds, max($sessionLifetimeSeconds, is_int($configuredSeconds) ? $configuredSeconds : $sessionLifetimeSeconds));
    }

    /**
     * Laravel accepts the digit string of an uncast `env('SESSION_LIFETIME')`, as skeletons before
     * Laravel 11 ship it.
     *
     * @throws InvalidArgumentException when session.lifetime is not a whole number of minutes
     */
    public static function sessionLifetimeMinutes(): int
    {
        $lifetimeMinutes = filter_var(Config::get('session.lifetime'), FILTER_VALIDATE_INT);

        if ($lifetimeMinutes === false) {
            throw new InvalidArgumentException('session.lifetime must be a whole number of minutes.');
        }

        return max(1, $lifetimeMinutes);
    }

    /** Provide the default even if the host cached its config before this key existed. */
    public static function maximumRetentionSeconds(): int
    {
        return Config::integer('oidc.backchannel_logout.max_retention_seconds', 2_592_000);
    }

    /** Compare in minutes so even an oversized session lifetime cannot overflow. */
    public static function isSessionLifetimeCovered(): bool
    {
        return self::sessionLifetimeMinutes() <= intdiv(self::maximumRetentionSeconds(), 60);
    }
}

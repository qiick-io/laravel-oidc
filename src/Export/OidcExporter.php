<?php

declare(strict_types=1);

namespace Qiick\Oidc\Export;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\QueryException;
use InvalidArgumentException;
use Qiick\Oidc\Erasure\OidcEraser;
use Qiick\Oidc\Erasure\OrganisationScopeUnsupportedException;
use Qiick\Oidc\Models\OidcLogoutRevocation;
use Qiick\Oidc\Models\UserIdentity;
use RuntimeException;
use SensitiveParameter;

/**
 * Exports one person's OIDC data for a GDPR access (Art. 15) or portability
 * (Art. 20) request (fleet rule F37). It mirrors {@see OidcEraser}: the same
 * subject keys, the same selection and the same two stores, so a row the
 * eraser would touch is a row this export returns.
 *
 * It writes nothing and logs nothing. Internal bigint ids (`id`, `user_id`)
 * and the logout `replay_key` digest stay out: the first never leave the
 * database, the second is a token hash. Every value is a JSON-encodable
 * scalar or null; dates are RFC 3339 in UTC, JSON columns are JSON strings.
 *
 * @api
 *
 * @phpstan-type ExportRow array<string, scalar|null>
 * @phpstan-type ExportStore array{basis: 'provided'|'observed', rows: list<ExportRow>}
 */
final readonly class OidcExporter
{
    /**
     * @param  list<string>  $publicIds  identity public ids, the same trust boundary as the eraser's
     * @return array{user_identities: ExportStore, oidc_logout_revocations: ExportStore}
     *
     * @throws InvalidArgumentException when a key is not the shape the eraser accepts
     * @throws OrganisationScopeUnsupportedException when an organisation is named: OIDC identities are global
     */
    public function export(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] array $publicIds = [],
        ?string $organisationId = null,
    ): array {
        OidcEraser::validateSubjectKeys($userId, $userPublicId, $publicIds);

        if ($organisationId !== null) {
            throw new OrganisationScopeUnsupportedException('OIDC identity export is global.');
        }

        try {
            $identities = UserIdentity::query()
                ->where(function (Builder $query) use ($userId, $publicIds): void {
                    $query->where('user_id', $userId)->orWhereIn('public_id', $publicIds);
                })
                ->orderBy('id')
                ->get();
            $revocations = $identities
                ->flatMap(fn (UserIdentity $identity) => OidcLogoutRevocation::query()->attributableTo($identity->issuer, $identity->subject)->get())
                ->unique('id')
                ->sortBy('id');
        } catch (QueryException) {
            // QueryException includes interpolated bindings, including subject IDs.
            throw new RuntimeException('OIDC export database operation failed.');
        }

        return [
            // The link the person made by signing in, with what their IdP released.
            'user_identities' => [
                'basis' => 'provided',
                'rows' => array_values($identities->map(fn (UserIdentity $identity): array => [
                    'public_id' => $identity->public_id,
                    'issuer' => $identity->issuer,
                    'provider_key' => $identity->provider_key,
                    'subject' => $identity->subject,
                    'subject_type' => $identity->subject_type,
                    'link_method' => $identity->link_method,
                    'email_at_link' => $identity->email_at_link,
                    'email_verified_at_link' => $identity->email_verified_at_link,
                    'preferred_username_at_link' => $identity->preferred_username_at_link,
                    'name_at_link' => $identity->name_at_link,
                    'last_login_at' => self::instant($identity->last_login_at),
                    'last_auth_time_at' => self::instant($identity->last_auth_time_at),
                    'last_acr' => $identity->last_acr,
                    'last_amr' => self::json($identity->last_amr),
                    'last_id_token_alg' => $identity->last_id_token_alg,
                    'metadata' => self::json($identity->metadata),
                    'created_at' => self::instant($identity->created_at),
                    'updated_at' => self::instant($identity->updated_at),
                ])->all()),
            ],
            // Security log the IdP sent about the person's sessions.
            'oidc_logout_revocations' => [
                'basis' => 'observed',
                'rows' => array_values($revocations->map(fn (OidcLogoutRevocation $revocation): array => [
                    'issuer' => $revocation->issuer,
                    'channel' => $revocation->channel,
                    'sub' => $revocation->sub,
                    'sid' => $revocation->sid,
                    'jti' => $revocation->jti,
                    'received_at' => self::instant($revocation->received_at),
                    'expires_at' => self::instant($revocation->expires_at),
                    'metadata' => self::json($revocation->metadata),
                    'created_at' => self::instant($revocation->created_at),
                ])->all()),
            ],
        ];
    }

    private static function instant(?CarbonImmutable $instant): ?string
    {
        return $instant?->toIso8601ZuluString();
    }

    /**
     * @param  array<array-key, mixed>|null  $value
     */
    private static function json(?array $value): ?string
    {
        return $value === null ? null : json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}

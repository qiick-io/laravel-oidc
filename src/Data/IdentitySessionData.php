<?php

declare(strict_types=1);

namespace Qiick\Oidc\Data;

use Closure;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Support\Facades\Crypt;
use Qiick\Oidc\Factories\SecretReaderFactory;
use Qiick\Oidc\Services\IdentityIdentifierService;

/**
 * What the local session remembers about the SSO login that created it:
 * enough to send `id_token_hint` on logout and to match a back-channel
 * logout by `sid` or `sub`.
 *
 * `format_version` versions this payload, so a later shape can be told apart. The value
 * always holds the plain id_token; the stored form is the data object's own
 * concern: toArray() writes version 3, with the id_token encrypted by the app
 * key so a session store dump does not leak it, and fromArray() decrypts it.
 *
 * Versions read side by side (docs/stored-formats.md):
 * - 3: `id_token` is a Laravel encrypter payload and `id_token_cipher` names
 *   the cipher that wrote it. It is read with the app key and
 *   `APP_PREVIOUS_KEYS` only while that cipher is still `app.cipher`: after
 *   a cipher change the value reads as null and the SSO session ends (a
 *   rare, deliberate operator action; docs/stored-formats.md).
 * - 2 (beta.7 to beta.9): the same payload without the cipher name, read with
 *   the configured cipher, the only one it can have been written with.
 * - 1 (beta.6 and earlier, or no `format_version`): the raw id_token.
 *
 * `formatVersion` says which version was read, so the session can be
 * upgraded to the current one. Any other version, an unknown cipher, or an
 * id_token that does not decrypt reads as null, so the middleware ends the
 * session instead of silently dropping revocability (fail closed).
 *
 * @internal Not part of the public API (docs/public-api.md); it can change in any release.
 */
final readonly class IdentitySessionData
{
    public const int FORMAT_VERSION = 3;

    /** @var Closure(): string */
    private Closure $readIdToken;

    /**
     * @param  list<string>|null  $amr
     */
    public function __construct(
        public string $issuer,
        public string $subject,
        public ?string $sessionId,
        #[\SensitiveParameter] string $idToken,
        public int $authenticatedAt,
        public int $formatVersion = self::FORMAT_VERSION,
        public ?string $acr = null,
        public ?array $amr = null,
        public ?int $authTime = null,
    ) {
        $this->readIdToken = SecretReaderFactory::make($idToken);
    }

    /** The plain id_token, for `id_token_hint` on logout; never a property, so dumps do not show it. */
    public function idToken(): string
    {
        return ($this->readIdToken)();
    }

    /**
     * @return array{
     *     issuer: string,
     *     subject: string,
     *     session_id: ?string,
     *     id_token: string,
     *     id_token_cipher: string,
     *     authenticated_at: int,
     *     format_version: int,
     *     acr: ?string,
     *     amr: ?list<string>,
     *     auth_time: ?int
     * }
     */
    public function toArray(): array
    {
        return [
            'issuer' => $this->issuer,
            'subject' => $this->subject,
            'session_id' => $this->sessionId,
            // Not the Crypt facade: __callStatic() would carry the plain token in its trace arguments.
            'id_token' => app(StringEncrypter::class)->encryptString($this->idToken()),
            'id_token_cipher' => self::currentCipher(),
            'authenticated_at' => $this->authenticatedAt,
            'format_version' => self::FORMAT_VERSION,
            'acr' => $this->acr,
            'amr' => $this->amr,
            'auth_time' => $this->authTime,
        ];
    }

    /**
     * Rebuilds the value from the session, or null when the stored value is
     * absent, incomplete, an unknown format_version or cipher, or an encrypted
     * id_token that does not decrypt (another app key, tampering): fail closed.
     */
    public static function fromArray(mixed $attributes): ?self
    {
        if (! is_array($attributes)
            || ! is_string($attributes['issuer'] ?? null)
            || ! is_string($attributes['subject'] ?? null)
            || ! is_string($attributes['id_token'] ?? null)
            || ! is_int($attributes['authenticated_at'] ?? null)) {
            return null;
        }

        // Only an absent marker means version 1: an explicit null is malformed, and
        // reading it as v1 would hand ciphertext out as the raw id_token.
        $formatVersion = array_key_exists('format_version', $attributes) ? $attributes['format_version'] : 1;

        if (! in_array($formatVersion, [1, 2, self::FORMAT_VERSION], true)) {
            return null;
        }

        $idToken = match ($formatVersion) {
            1 => $attributes['id_token'],
            2 => self::decrypt($attributes['id_token']),
            // Laravel's payload does not name its cipher, so only the stored name says it still matches.
            3 => ($attributes['id_token_cipher'] ?? null) === self::currentCipher() ? self::decrypt($attributes['id_token']) : null,
        };

        if ($idToken === null) {
            return null;
        }

        $sessionId = $attributes['session_id'] ?? null;

        // Revoke sessions saved by older versions if their identifiers cannot be compared safely.
        if (IdentityIdentifierService::hasInvalidCharacters($attributes['issuer'])
            || IdentityIdentifierService::hasInvalidCharacters($attributes['subject'])
            || (is_string($sessionId) && IdentityIdentifierService::hasInvalidCharacters($sessionId))) {
            return null;
        }

        $authenticationContext = $attributes['acr'] ?? null;
        $authenticationMethods = $attributes['amr'] ?? null;
        $authenticationTime = $attributes['auth_time'] ?? null;

        if ($authenticationMethods !== null) {
            if (! is_array($authenticationMethods)) {
                return null;
            }

            foreach ($authenticationMethods as $authenticationMethod) {
                if (! is_string($authenticationMethod)) {
                    return null;
                }
            }

            /** @var list<string> $authenticationMethods */
        }

        return new self(
            issuer: $attributes['issuer'],
            subject: $attributes['subject'],
            sessionId: is_string($sessionId) ? $sessionId : null,
            idToken: $idToken,
            authenticatedAt: $attributes['authenticated_at'],
            formatVersion: $formatVersion,
            acr: is_string($authenticationContext) ? $authenticationContext : null,
            amr: $authenticationMethods,
            authTime: is_int($authenticationTime) ? $authenticationTime : null,
        );
    }

    /**
     * The cipher Crypt writes with, normalised as Laravel's encrypter does.
     */
    private static function currentCipher(): string
    {
        return strtolower(config()->string('app.cipher'));
    }

    /**
     * Null when the value does not decrypt (another app key, tampering), so
     * the caller fails closed.
     */
    private static function decrypt(string $payload): ?string
    {
        try {
            return Crypt::decryptString($payload);
        } catch (DecryptException) {
            return null;
        }
    }
}

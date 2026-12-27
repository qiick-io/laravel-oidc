<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Monolog\Formatter\JsonFormatter;
use Monolog\Level;
use Monolog\LogRecord;
use Qiick\Oidc\Data\AuthenticatedIdentityData;
use Qiick\Oidc\Data\ProviderConfigurationData;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;

/**
 * Builds an identity from claims and an id_token whose header is `$header`
 * (the signature is not checked here: the validator already did).
 *
 * @param  array<string, mixed>  $claims
 * @param  array<string, mixed>|string  $header
 */
function identityWithIdTokenHeader(array $claims = [], array|string $header = ['alg' => 'RS256']): AuthenticatedIdentityData
{
    $encodedHeader = JWT::urlsafeB64Encode(is_string($header) ? $header : json_encode($header, JSON_THROW_ON_ERROR));

    return new AuthenticatedIdentityData('https://idp.example.com', 'subject', $claims, "{$encodedHeader}.payload.signature", 'access-token', null);
}

it('treats the requested authentication context as met unless told otherwise', function (): void {
    expect(identityWithIdTokenHeader()->isRequestedAuthenticationContextMet)->toBeTrue();
});

it('keeps identity tokens out of automatic exports, dumps and log context', function (): void {
    $identity = identityWithIdTokenHeader(['name' => 'Private Profile']);
    $log = (new JsonFormatter)->format(new LogRecord(new DateTimeImmutable, 'test', Level::Warning, 'Identity context', ['identity' => $identity]));
    $dump = (new CliDumper)->dump((new VarCloner)->cloneVar($identity), true);
    $json = json_encode($identity, JSON_THROW_ON_ERROR);
    $nativeDump = print_r($identity, true);

    foreach ([$json, $log, $dump, $nativeDump, print_r((array) $identity, true), var_export($identity, true), json_encode((array) $identity, JSON_THROW_ON_ERROR)] as $output) {
        expect($output)->not->toContain($identity->idToken(), $identity->accessToken());
    }

    expect(json_decode($json, true, flags: JSON_THROW_ON_ERROR))->toBe([
        'issuer' => 'https://idp.example.com',
        'subject' => 'subject',
        'isRequestedAuthenticationContextMet' => true,
        'callbackStartedAt' => null,
    ])->and($nativeDump)->toContain('[subject] => subject')->not->toContain('Private Profile')
        ->and($log)->not->toContain('Private Profile');
});

it('refuses to serialize or restore authenticated request identities', function (): void {
    $identity = identityWithIdTokenHeader();
    $class = AuthenticatedIdentityData::class;
    $payload = sprintf('O:%d:"%s":0:{}', strlen($class), $class);

    expect(fn () => serialize($identity))->toThrow(LogicException::class, 'cannot be serialized')
        ->and(fn () => unserialize($payload, ['allowed_classes' => [$class]]))->toThrow(LogicException::class, 'cannot be unserialized');
});

it('reads acr only as a non-empty string', function (mixed $acr, ?string $expected): void {
    expect(identityWithIdTokenHeader(['acr' => $acr])->acr())->toBe($expected);
})->with([
    'a value' => ['urn:qiick:loa:mfa', 'urn:qiick:loa:mfa'],
    'empty' => ['', null],
    'not a string' => [2, null],
]);

it('reads amr only as a list of non-empty strings', function (mixed $amr, ?array $expected): void {
    expect(identityWithIdTokenHeader(['amr' => $amr])->amr())->toBe($expected);
})->with([
    'a list' => [['pwd', 'otp'], ['pwd', 'otp']],
    'an empty list' => [[], []],
    'an empty member first' => [['', 'otp'], null],
    'an empty member last' => [['pwd', ''], null],
    'a number member' => [['pwd', 1], null],
    'not a list' => ['mfa', null],
]);

it('reads the signing algorithm from the id_token header', function (array|string $header, ?string $expected): void {
    expect(identityWithIdTokenHeader(header: $header)->idTokenAlgorithm())->toBe($expected);
})->with([
    'an algorithm' => [['alg' => 'ES256'], 'ES256'],
    'an empty algorithm' => [['alg' => ''], null],
    'no algorithm' => [['typ' => 'JWT'], null],
    'a number algorithm' => [['alg' => 256], null],
    'a header that is not an object' => ['"RS256"', null],
    'a header that is not JSON' => ['{', null],
]);

it('reads no algorithm from a token that is not three segments', function (string $idToken): void {
    $identity = new AuthenticatedIdentityData('https://idp.example.com', 'subject', [], $idToken, 'access-token', null);

    expect($identity->idTokenAlgorithm())->toBeNull();
})->with(function (): array {
    $header = JWT::urlsafeB64Encode('{"alg":"RS256"}');

    return ['two segments' => ["{$header}.payload"], 'four segments' => ["{$header}.payload.signature.extra"]];
});

it('treats a client without a secret, or with an empty one, as public', function (?string $clientSecret, bool $isPublic): void {
    $configuration = new ProviderConfigurationData('https://idp.example.com', 'client', $clientSecret, 'https://app.example.com/callback', ['openid']);

    expect($configuration->isPublicClient())->toBe($isPublic);
})->with([
    'no secret' => [null, true],
    'an empty secret' => ['', true],
    'a secret' => ['secret', false],
]);

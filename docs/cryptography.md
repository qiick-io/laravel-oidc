# Cryptography

The package verifies signed ID tokens and logout tokens with keys from the identity provider's JWKS. It has no token-signing private key of its own. `oidc.id_token.algorithms` defaults to `RS256` and can enable `RS384`, `RS512`, `PS256`, `ES256` and `ES384`. Unknown, unsecured and symmetric signing algorithms are refused. RSA keys must have at least 2048 bits and EC keys must match the algorithm's curve.

| Use | Algorithm and key lifecycle |
| --- | --- |
| JWT signature verification | RSA PKCS #1 v1.5, RSA-PSS or ECDSA as selected by the configured JWS algorithm. JWKS keys rotate by `kid`. An unknown `kid` triggers a rate-limited refetch. |
| PKCE and access token binding | PKCE uses `S256` with a random verifier. The ID token's `at_hash` uses SHA-256, SHA-384 or SHA-512 according to the JWS algorithm. |
| Login and logout correlation | `state`, `nonce` and logout `state` use 32 random bytes per flow. |
| Session ID token encryption | Laravel's encrypter uses `app.cipher` and `APP_KEY`. `APP_PREVIOUS_KEYS` allows key rotation with sessions in flight. |
| Logout replay, activity correlation and cache keys | Current digests use SHA-256. Versioned formats and legacy readers are documented in [Stored formats](./stored-formats.md). |
| Token endpoint client authentication | The package supports `client_secret_basic`, `client_secret_post` and public clients with PKCE. The operator rotates client credentials at the IdP. |
| Provisioned credentials | The app hashes the JIT user's randomly generated password using its Laravel hashing configuration. Laravel and the package rotate remember tokens when invalidating a remembered login. |
| TLS to the IdP | The HTTP client verifies certificates and relies on the system TLS stack for protocol, cipher and key exchange negotiation. Outbound pins the resolved destination address. |

The supported JWT signature algorithms use classical public-key cryptography. Supporting a post-quantum signature algorithm will require support in both the IdP and the token verification stack. The package stores the algorithm name as `TEXT` in the identity row. Encoded tokens with larger signatures can exceed cookie session limits or URL length limits when sent as logout hints.

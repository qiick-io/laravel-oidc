# 2026-11-22: Defer the multi-provider registry

The maintainer accepted the 1.0 standards review. The package supports one configured OpenID Provider at a time. Identity matching stays keyed by the exact `(issuer, subject)` pair.

The `user_identities.subject_type` and `user_identities.provider_key` columns are reserved for the multi-provider registry (L4). Package login and import leave `subject_type` `NULL` until that work defines how to populate it. This preserves space for provider and subject metadata before the first stable migration freeze.

Amended 2026-11-30 (pre-RC freeze, decision 11): `provider_key` is never `NULL`. Every row written by the single-provider package carries `'default'`, and the identity's unique keys include it: (`issuer`, `provider_key`, `subject`) and (`user_id`, `issuer`, `provider_key`). A unique key that relies on a nullable column lets duplicates through on every engine, and changing a unique key after 1.0 rebuilds the index of a frozen table. With the key in place now, the registry can link one person through two client registrations at one issuer (an IdP that issues pairwise subjects per client gives them two subjects) without a schema change. The registry arrives as its own `ProviderRegistryContract`, not as a new parameter of `ProviderConfigurationRepositoryContract::configuration()`, because apps implement that contract.

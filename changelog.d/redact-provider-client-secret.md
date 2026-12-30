### Security

- **Client secret kept out of debug output.** `ProviderConfigurationData` no longer holds the client secret in a property, so `dump()`, `dd()`, `var_dump()`, `print_r()`, `var_export()`, array casts, log context and stack traces never show it. The id_token remembered for the SSO session is protected the same way. Read the secret with `clientSecret()`. PHP serialization of a `ProviderConfigurationData` now fails.

### Deprecated

- **`ProviderConfigurationData::$clientSecret`.** Reading the property raises an `E_USER_DEPRECATED` notice for the rest of the 1.0.0 release candidates and stops working in `1.0.0`. Call `clientSecret()` instead ([upgrade notes](./UPGRADING.md#unreleased)).

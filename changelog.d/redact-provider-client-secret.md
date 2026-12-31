### Security

- **Client secret kept out of debug output.** `ProviderConfigurationData` no longer holds the client secret in a property. `dump()`, `dd()`, `var_dump()`, `print_r()`, `var_export()`, array casts, JSON and log context of the object do not show it, and neither do stack trace frames that receive the object. Read the secret with `clientSecret()`. `serialize()` and `unserialize()` of the object throw `LogicException`, also for a payload an earlier release wrote, so drop cached copies before you deploy ([upgrade notes](./UPGRADING.md#unreleased)).
- **Session id_token kept out of debug output.** The id_token remembered for the SSO session is protected the same way. It no longer appears in a stack trace when the session cannot be encrypted.

### Deprecated

- **`ProviderConfigurationData::$clientSecret`.** Reading the property raises an `E_USER_DEPRECATED` notice for the rest of the 1.0.0 release candidates and stops working in `1.0.0`. Call `clientSecret()` instead ([upgrade notes](./UPGRADING.md#unreleased)).

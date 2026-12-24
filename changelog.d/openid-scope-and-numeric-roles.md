### Fixed

- **`openid` is always requested.** When an app's own provider repository returned scopes without `openid`, the authorization request left it out. `ProviderConfigurationData` now adds it, as the README says.
- **IdP roles and groups with a numeric name can be mapped.** PHP stores the key `'1001'` in `oidc.roles.map` as an integer. The boot refused such a map, and a map set at runtime lost the entry. An entry without its role name (key `0`) is still refused.
- The provisioning contract says that the email can be unverified when `oidc.require_verified_email` is off.

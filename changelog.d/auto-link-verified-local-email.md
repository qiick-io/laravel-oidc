### Security

- **Auto-link needs a verified local email for every user model (GHSA-mx9r-g2h5-v4qc).** The local address was checked only for models that implement `MustVerifyEmail`. With another model, an SSO login could be linked to an account that someone else had registered with that address and whose password they still know. Such an account is now refused with `local_email_not_verified`. Auto-link is off by default.

### Upgrade notes

- If you use auto-link, check that `email_verified_at` is filled only for people who proved that they own the address. A local account without it is no longer linked. Verify the address, or link the person with `oidc:import-legacy-subjects`.
- Review existing links with `link_method = 'auto_link_email'` in `user_identities` whose user has no `email_verified_at`.

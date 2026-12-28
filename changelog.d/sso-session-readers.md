### Added

- `StepUpAuthenticationService` can report pending or stored SSO state, including an expired challenge that left an unreadable identity. It also returns the completed SSO session's issuer, subject and authentication timestamps through a readonly `SsoSessionIdentityData`.

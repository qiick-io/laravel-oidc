### Added

- **Step-up through SSO.** `StepUpAuthenticationService` starts a new authentication at the IdP and exchanges its code for a component that owns `state`, nonce and the PKCE verifier, such as `qiick/laravel-access`. It refuses an answer from another IdP account than the signed-in user's. `isSsoSession()` tells whether a session came from an SSO login. Apps no longer need the internal discovery, HTTP and token services for this.
- `AuthorizationCodeFlowService::assertProviderIsUsable()` checks an issuer against a fresh discovery document, for a settings page.

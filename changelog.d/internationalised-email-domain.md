### Fixed

- **Email addresses with an internationalised domain.** Auto-link and provisioning refused a verified address such as `anna@müller.example` with "missing email claim". The domain is now converted to its ASCII form (`xn--mller-kva.example`), and the new user is stored with it. An existing local account and `oidc.allowed_domains` match in either spelling.

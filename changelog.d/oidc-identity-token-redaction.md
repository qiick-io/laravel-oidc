### Security

- Keep tokens out of authenticated identity casts, JSON and log output. Expose raw tokens through explicit accessors and refuse PHP serialization of these request-scoped identities.

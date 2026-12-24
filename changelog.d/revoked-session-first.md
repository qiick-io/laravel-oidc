### Security

- **A session ended by the identity provider is closed before any other middleware runs.** The check ran directly before `auth`. Middleware that an app placed between `StartSession` and `auth` still saw the signed-out user on the first request after a logout. The check now runs right after `StartSession`, also when an app provider adds its own middleware there later.

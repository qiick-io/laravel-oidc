### Fixed

- **Bounded reads.** `OidcExporter` and `OidcEraser` read a person's identities, SIDs and logout revocations in ordered pages instead of loading each set at once. The eraser still runs in one transaction and erases the same rows; the export keeps its array shape. The break-glass check of `oidc:configure`, the Fortify enrolment check and the case-insensitive email lookup at sign-in scan users in id-ordered pages, and the email lookup stops at the second match.

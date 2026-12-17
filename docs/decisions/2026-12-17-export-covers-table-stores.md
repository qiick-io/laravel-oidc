# 2026-12-17: The export covers the two table stores, not the eraser's counters

Fleet rule F37 says an exporter returns exactly the store names of its eraser's `ErasureReport`. `OidcEraser` reports five entries: the tables `user_identities` and `oidc_logout_revocations`, the counters `cleartext:oidc_logout_revocations.sid` and `cleartext:oidc_logout_revocations.replay_key`, and `cache:<store>`. `OidcExporter::export()` returns the two tables only. The F36–F46 audit of 2026-12-17 asked to reconcile this or write it down, because the export shape freezes at `1.0.0`.

Decision:

- The export keeps exactly two keys, `user_identities` and `oidc_logout_revocations`. This is a documented exception to the store-name parity of F37, not a gap in the data.
- A `cleartext:<table>.<column>` entry counts rows of a table that is already exported; as a store of its own it would repeat those rows, and F37 excludes sub-stores.
- The `cache:<store>` entries hold session cut-off times under keys that are SHA-256 digests of the issuer and the subject or session ID. They carry nothing the person can read that the `oidc_logout_revocations` rows do not, and F37 leaves digests out.
- Every cell is a scalar or `null`, as F37 requires: instants are RFC 3339 UTC strings and JSON columns are JSON strings. `tests/Feature/OidcExporterTest.php` (X1, X2) holds both the store list and the cell types.
- A later store with rows of its own (a new table, a disk) is added to the export under the eraser's name, in a minor release.

Review by: the first release that adds a store to `OidcEraser`.

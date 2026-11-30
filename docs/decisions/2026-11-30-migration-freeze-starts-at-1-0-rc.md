# 2026-11-30: The migration freeze starts at the first 1.0 release candidate

The maintainer approved this divergence from the fleet migration freeze (fleet rule F21, `migrations-frozen.sh`) during the pre-RC freeze review of #166.

The repository carries the unsuffixed tags `v0.1.0` to `v0.9.0`, the last one on `main`. They predate the `1.0.0` line, which started over at `1.0.0-beta.1`, and no released qiick product ever installed a `v0.x` of the package: Externa's `main` has no `laravel-oidc`, and the products' development branches require `^1.0@beta`. The fleet checker treats any `vX.Y.Z` tag as stable, so it would freeze the two `create_` migrations as they were on `main` and refuse the pre-RC folds (decisions 3, 4, 5 and 11 of the 2026-11-30 pre-freeze brief).

Decision:

- The `v0.x` tags are not stable releases of this package for the purpose of the migration freeze. The freeze starts at the first `1.0.0` release candidate: from that tag on, `database/migrations/` is forward-only and additive, and a schema change is a new migration that follows expand / contract.
- Until then, schema changes edit the `create_` migrations, as during the betas.
- An install of any `v0.x` or `1.0.0-beta` recreates both package tables when it moves to `1.0` (UPGRADING.md, "Recreate the package tables").
- The repository runs no `migrations-frozen` job until the first release candidate; adding it is part of cutting that RC, together with a `database/migrations/.frozen` baseline of the RC's two migrations.

Review by: the first `1.0.0` release candidate.

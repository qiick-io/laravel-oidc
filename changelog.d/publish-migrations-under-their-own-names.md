### Fixed

- **Publishing the migrations of an installed app.** `vendor:publish --tag=oidc-migrations` gave the copies a new date, so the next `migrate` tried to create tables that already existed and failed. The copies now keep the package's file names. The internal `.frozen` file is no longer published.
- The README names the `webhook_*` tables and the scheduled command that `qiick/laravel-outbound` adds, and says which UUID to pass to the eraser and exporter when the user model has no `public_id`.

### Upgrade notes

- If your app ran the dated copies that an earlier release published, keep them and do not publish again. If those copies are still pending, delete them and publish again.

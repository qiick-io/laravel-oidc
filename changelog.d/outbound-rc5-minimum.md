### Security

- **Outbound minimum.** The package requires `qiick/laravel-outbound:^1.0.0-rc.5`. Releases up to rc.4 are affected by [GHSA-47xv-f877-7fwf](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-47xv-f877-7fwf) and [GHSA-r3pv-xv7j-p946](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-r3pv-xv7j-p946), and Composer refuses to install them. CI tests rc.5 as the minimum.

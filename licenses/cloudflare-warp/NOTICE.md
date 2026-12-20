# Cloudflare WARP Linux client notice

The GitHub source release contains code and build recipes, not a prebuilt
Cloudflare WARP package or OCI image. `Dockerfile.warp` downloads the pinned
proprietary `cloudflare-warp` package (`2026.9.3927.0`) from Cloudflare's
official package repository when a user builds an image. The package is not
covered by this repository's MIT license.

Cloudflare's [Application Terms of Service](https://www.cloudflare.com/application/terms/)
grant a limited, personal, revocable, non-transferable right to use the
application on a device the user owns or controls. The terms do not explicitly
grant a right to redistribute the package. A user who builds or publishes an
image containing WARP must independently review and comply with the applicable
terms; this notice is not a license or permission.

Cloudflare publishes its [third-party license information](https://developers.cloudflare.com/warp-client/legal/3rdparty/)
for its desktop applications. Refer to Cloudflare's current information for
the notices applicable to the Linux package; no proprietary license text is
reproduced here.

# Third-party notices

These notices identify named upstream components that the brktun build recipes
can include in images. GitHub source releases contain code and build recipes,
not the prebuilt component binaries. The project license in the repository
root does not replace these component licenses.

| Component | Version included or pinned | License | Upstream source and included notice |
| --- | --- | --- | --- |
| Knot Resolver (`kresd`) | 6.5.1 | GPL-3.0-or-later | [Upstream source](https://github.com/CZ-NIC/knot-resolver/tree/v6.5.1); [COPYING](knot-resolver/COPYING) |
| Knot DNS libraries | 3.6.3 | GPL-2.0-or-later | [Pinned source archive](https://secure.nic.cz/files/knot-dns/knot-3.6.3.tar.xz); [COPYING](knot-dns/COPYING). The build applies [`knot/patches/mldsa44-alg18.patch`](../knot/patches/mldsa44-alg18.patch). |
| AdGuard dnsproxy | v0.87.1 | Apache-2.0 | [Upstream source](https://github.com/AdguardTeam/dnsproxy/tree/v0.87.1); [LICENSE](dnsproxy/LICENSE) |
| GOST | 3.3.3 (v3) | MIT | [Upstream source](https://github.com/go-gost/gost/tree/v3.3.3); [LICENSE](gost/LICENSE) |
| Hev SOCKS5 server | 2.15.0 | MIT | [Upstream source](https://github.com/heiher/hev-socks5-server/tree/2.15.0); [LICENSE](hev-socks5-server/LICENSE) |
| Hev SOCKS5 core | pinned commit `d9c3901151692cd890f4a441f84d7c9cdb84540a` | MIT | [Upstream source](https://github.com/heiher/hev-socks5-core/tree/d9c3901151692cd890f4a441f84d7c9cdb84540a); [LICENSE](hev-socks5-core/LICENSE) |
| Hev task system | pinned commit `9d9ecaeda89b063111def23cce37c4737a5c177d` | MIT | [Upstream source](https://github.com/heiher/hev-task-system/tree/9d9ecaeda89b063111def23cce37c4737a5c177d); [LICENSE](hev-task-system/LICENSE) |
| Hev YAML library | pinned commit `0c82efd10dc67b9e7f159d2c7f5d1dc3c1b5bc11` | MIT | [Upstream source](https://github.com/heiher/yaml/tree/0c82efd10dc67b9e7f159d2c7f5d1dc3c1b5bc11); [License](hev-yaml/License) |
| Cloudflare WARP Linux client | 2026.9.3927.0 | Proprietary; governed by Cloudflare's Application Terms of Service | [Official Linux package](https://pkg.cloudflareclient.com/); [Application Terms of Service](https://www.cloudflare.com/application/terms/); [WARP legal page](https://developers.cloudflare.com/warp-client/legal/); [third-party license information](https://developers.cloudflare.com/warp-client/legal/3rdparty/). See [WARP notice](cloudflare-warp/NOTICE.md). |

The GOST entry describes the pinned v3 image. Any v2 rollback build must be
checked against the license and notices for its exact source revision.

This list covers the requested direct components, not every transitive Go
module or operating-system package in a user-built image. Their own license
and copyright notices must also be retained. If an image containing GPL-covered
binaries is published, the publisher has corresponding-source obligations
under the relevant GPL terms, including the Knot DNS source and the patch used
to build its libraries. This index alone is not a source offer or a
legal-compliance determination.

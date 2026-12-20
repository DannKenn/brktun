# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=brktun-base:local
ARG GOST_IMAGE=brktun-gost:local
ARG HEV_IMAGE=brktun-hev:local
ARG WARP_IMAGE=brktun-warp:local

ARG IMAGE_VARIANT=full
ARG INCLUDE_WARP=true
ARG INCLUDE_GOST=true
ARG INCLUDE_HEV=true
ARG WARP_VERSION=2026.9.3927.0

# Used for GOST runtime metadata and validation.
ARG GOST_LINE=v3

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS builder

ARG TARGETARCH
ARG TARGETOS=linux
ARG COMMIT_SHA=unknown
ARG IMAGE_VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./

# The binary is built without VCS metadata and with stable paths/build IDs.
ENV GOFLAGS=-mod=readonly
ENV CGO_ENABLED=0
RUN --mount=type=cache,id=wdns-go-mod,target=/go/pkg/mod \
    for attempt in 1 2 3 4 5; do go mod download && break; [ "$attempt" -lt 5 ] || exit 1; sleep $((attempt * 3)); done
COPY internal ./internal
COPY cmd/brktun ./cmd/brktun
RUN --mount=type=cache,id=wdns-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=wdns-go-build,target=/root/.cache/go-build \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH:-amd64} go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.manifestPath=/usr/share/brktun/capabilities.json -X main.buildVersion=${IMAGE_VERSION}" \
      -o /out/brktun \
      ./cmd/brktun

# hadolint ignore=DL3006
FROM ${GOST_IMAGE} AS gost-package

# hadolint ignore=DL3006
FROM ${HEV_IMAGE} AS hev-package

# hadolint ignore=DL3006
FROM ${WARP_IMAGE} AS warp-package

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS dnsproxy-builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG TARGETOS=linux
ARG DNSPROXY_VERSION=v0.87.1
ARG DNSPROXY_SOURCE_URL=https://github.com/AdguardTeam/dnsproxy/archive/refs/tags/v0.87.1.tar.gz
ARG DNSPROXY_SOURCE_SHA256=bfe77e8a543b390670dfefd9bdc70d764bb9f7233c2e3856611ac5b37f945c47
WORKDIR /src/dnsproxy
COPY dnsproxy/go.mod.pinned /src/dnsproxy/go.mod.pinned
COPY dnsproxy/go.sum.pinned /src/dnsproxy/go.sum.pinned
ENV GOFLAGS=-mod=readonly
ENV CGO_ENABLED=0
ENV GOTOOLCHAIN=local
RUN --mount=type=cache,id=wdns-dnsproxy-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=wdns-dnsproxy-go-build,target=/root/.cache/go-build \
    set -eux; \
    curl --retry 5 --retry-all-errors --retry-delay 3 --max-time 180 -fsSL "${DNSPROXY_SOURCE_URL}" -o /tmp/dnsproxy.tar.gz; \
    echo "${DNSPROXY_SOURCE_SHA256}  /tmp/dnsproxy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/dnsproxy.tar.gz --strip-components=1 -C /src/dnsproxy; \
    rm -f /tmp/dnsproxy.tar.gz; \
    cp /src/dnsproxy/go.mod.pinned /src/dnsproxy/go.mod; \
    cp /src/dnsproxy/go.sum.pinned /src/dnsproxy/go.sum; \
    for attempt in 1 2 3 4 5; do go mod download && break; [ "$attempt" -lt 5 ] || exit 1; sleep $((attempt * 3)); done; \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH:-amd64} go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w -buildid= -X github.com/AdguardTeam/golibs/version.version=${DNSPROXY_VERSION}" \
      -o /out/dnsproxy \
      .

# hadolint ignore=DL3006
FROM ${BASE_IMAGE} AS warp-gost
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG IMAGE_VARIANT=full
ARG GOST_LINE
ARG TARGETARCH
ARG GOST_VERSION=3.3.3
ARG GOST_SOURCE_SHA256=2c79c7675894cfd5849d646f037dc82e4278cd43439e3e0b0160fdf112269564
ARG GOST_SOURCE_COMMIT=3d514c57230bfa524aa89087da5580b314f1cd36
ARG GOST_DEP_COMPRESS=1.20.2
ARG GOST_DEP_QUIC_GO=0.63.0
ARG GOST_DEP_X_CRYPTO=0.60.0
ARG GOST_DEP_X_NET=0.64.0
ARG GOST_DEP_X_TEXT=0.44.0
ARG GOST_DEP_EDWARDS25519=absent
ARG GOST_DEP_WEBSOCKET=1.5.4-0.20240701034025-d67f41855da4
ARG DNSPROXY_VERSION=v0.87.1
ARG HEV_VERSION=2.15.0
ARG HEV_SOURCE_COMMIT=80ab3bffceb6dc9fee1e8f4cad7e54c9dd480127
ARG COMMIT_SHA=unknown
ARG IMAGE_VERSION=unknown

LABEL org.opencontainers.image.authors="Berkian"
LABEL org.opencontainers.image.version="${IMAGE_VERSION}"
LABEL org.opencontainers.image.revision="${COMMIT_SHA}"
LABEL com.berkian.wdns.variant="${IMAGE_VARIANT}"
LABEL org.opencontainers.image.gost-line="${GOST_LINE}"
LABEL org.opencontainers.image.gost-version="${GOST_VERSION}+go1.27.5"
LABEL org.opencontainers.image.gost-source-sha256="${GOST_SOURCE_SHA256}"
LABEL org.opencontainers.image.gost-source-commit="${GOST_SOURCE_COMMIT}"
LABEL org.opencontainers.image.gost-dep-compress="${GOST_DEP_COMPRESS}"
LABEL org.opencontainers.image.gost-dep-quic-go="${GOST_DEP_QUIC_GO}"
LABEL org.opencontainers.image.gost-dep-x-crypto="${GOST_DEP_X_CRYPTO}"
LABEL org.opencontainers.image.gost-dep-x-net="${GOST_DEP_X_NET}"
LABEL org.opencontainers.image.gost-dep-x-text="${GOST_DEP_X_TEXT}"
LABEL org.opencontainers.image.gost-dep-edwards25519="${GOST_DEP_EDWARDS25519}"
LABEL org.opencontainers.image.gost-dep-websocket="${GOST_DEP_WEBSOCKET}"
LABEL org.opencontainers.image.dnsproxy-version="${DNSPROXY_VERSION}"
LABEL org.opencontainers.image.hev-version="${HEV_VERSION}"
LABEL org.opencontainers.image.hev-source-commit="${HEV_SOURCE_COMMIT}"
# Refresh security-sensitive packages inherited from the pinned Debian base.
# Drop these overrides when BASE_IMAGE includes the fixes.
RUN set -eux; \
    sudo_version=1.9.16p2-3+deb13u5; \
    webkit_version=2.54.3-1~deb13u1; \
    dbus_version=1.16.6-0+deb13u1; \
    glibc_version=2.41-12+deb13u6; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      "sudo=${sudo_version}" \
      "libwebkit2gtk-4.1-0=${webkit_version}" \
      "libjavascriptcoregtk-4.1-0=${webkit_version}" \
      "dbus=${dbus_version}" "dbus-bin=${dbus_version}" \
      "dbus-daemon=${dbus_version}" "dbus-session-bus-common=${dbus_version}" \
      "dbus-system-bus-common=${dbus_version}" "dbus-user-session=${dbus_version}" \
      "libdbus-1-3=${dbus_version}" \
      "libc-bin=${glibc_version}" "libc6=${glibc_version}"; \
    rm -rf /var/lib/apt/lists/*
ARG INCLUDE_WARP=true
ARG INCLUDE_GOST=true
ARG INCLUDE_HEV=true
ARG WARP_VERSION=2026.9.3927.0
COPY --from=builder /out/brktun /usr/local/bin/brktun
COPY --from=dnsproxy-builder /out/dnsproxy /usr/local/bin/dnsproxy
RUN --mount=type=bind,from=warp-package,source=/out,target=/mnt/warp \
    --mount=type=bind,from=gost-package,source=/out,target=/mnt/gost \
    --mount=type=bind,from=hev-package,source=/out,target=/mnt/hev \
    set -eux; \
    if [ "${INCLUDE_WARP}" = "true" ]; then \
      dpkg-deb -f /mnt/warp/warp.deb Version | grep -Fx "${WARP_VERSION}"; \
      export DEBIAN_FRONTEND=noninteractive; \
      apt-get update; \
      apt-get install -y --no-install-recommends /mnt/warp/warp.deb; \
      rm -rf /var/lib/apt/lists/*; \
    fi; \
    if [ "${INCLUDE_GOST}" = "true" ]; then \
      install -m 0755 /mnt/gost/gost /usr/local/bin/gost; \
    fi; \
    if [ "${INCLUDE_HEV}" = "true" ]; then \
      install -m 0755 /mnt/hev/hev-socks5-server /usr/local/bin/hev-socks5-server; \
    fi
# Resolver configuration is mounted by the operator (Compose mounts the
# repository files by default). The base image's own Knot config is removed so
# an absent mount falls back to the repository copies bundled below.
RUN rm -f /etc/knot-resolver/config.yaml && \
    install -d -m 0755 -o root -g root /usr/share/brktun/defaults/knot /usr/share/brktun/defaults/dnsproxy
COPY --chmod=0644 knot/config.yaml /usr/share/brktun/defaults/knot/config.yaml
COPY --chmod=0644 dnsproxy/config.yaml /usr/share/brktun/defaults/dnsproxy/config.yaml
COPY licenses/ /usr/share/doc/brktun/licenses/
COPY knot/healthcheck.py /usr/local/bin/knot-healthcheck.py
COPY healthcheck/dnsproxy-doh.py /usr/local/bin/dnsproxy-doh-healthcheck.py
COPY healthcheck/index.sh \
     healthcheck/load-config.sh \
     healthcheck/curl-family.sh \
     healthcheck/connected-to-warp.sh \
     healthcheck/through-gost.sh \
     healthcheck/through-hev.sh \
     healthcheck/dnssec-canary.sh \
     healthcheck/transport-mode.sh \
     healthcheck/transport-state.sh \
     healthcheck/wireguard-direct.sh \
     healthcheck/wireguard-status.sh \
     healthcheck/wireguard-through-gost.sh \
     healthcheck/wireguard-through-hev.sh /healthcheck/
# Privileged resolv installer (root-owned; see scripts/privileged/). Mode is
# pinned at copy time so the invoking UID can never gain write access.
COPY --chmod=0755 scripts/privileged/wdns-install-resolv.sh /usr/local/bin/wdns-install-resolv
COPY --chmod=0755 scripts/privileged/wdns-install-egress.sh /usr/local/bin/wdns-install-egress
COPY --chmod=0755 scripts/privileged/wdns-wg-setup.sh /usr/local/bin/wdns-wg-setup
# /etc/wdns must be traversable by the warp user (provenance gate stats the
# policy files unprivileged before any sudo load); the base image does not
# guarantee the mode, so enforce it explicitly rather than inheriting it.
# Same for /etc/wireguard: wireguard-tools creates it 0700, but the transport
# conf mount (read-only, owned by the operator) must be readable by the
# unprivileged controller, which validates it before any privileged step.
RUN install -d -m 0755 -o root -g root /etc/wdns /etc/wireguard /etc/dnsproxy
RUN set -eux; \
    case "${INCLUDE_WARP}" in true|false) warp="${INCLUDE_WARP}" ;; *) exit 1 ;; esac; \
    case "${INCLUDE_GOST}" in true|false) gost="${INCLUDE_GOST}" ;; *) exit 1 ;; esac; \
    case "${INCLUDE_HEV}" in true|false) hev="${INCLUDE_HEV}" ;; *) exit 1 ;; esac; \
    install -d -m 0755 -o root -g root /usr/share/brktun; \
    printf '{"schema_version":1,"variant":"%s","components":{"warp":%s,"wireguard":true,"gost":%s,"hev":%s,"kresd":true,"dnsproxy":true,"dns_stub":true}}\n' \
      "${IMAGE_VARIANT}" "${warp}" "${gost}" "${hev}" \
      > /usr/share/brktun/capabilities.json; \
    chown root:root /usr/share/brktun/capabilities.json; \
    chmod 0644 /usr/share/brktun/capabilities.json
COPY --chmod=0644 nft/egress.nft /etc/wdns/egress.nft
COPY --chmod=0644 nft/egress-wg.nft /etc/wdns/egress-wg.nft
COPY --chmod=0644 nft/bootstrap.nft /etc/wdns/bootstrap.nft
COPY --chmod=0644 nft/bootstrap-wg.nft /etc/wdns/bootstrap-wg.nft
COPY --chmod=0644 nft/egress-wgonly.nft /etc/wdns/egress-wgonly.nft
COPY --chmod=0644 nft/egress-none.nft /etc/wdns/egress-none.nft
RUN set -eux; \
    if [ "${INCLUDE_GOST}" = "true" ]; then \
      case "${GOST_LINE}" in \
        v3) expected_gost_version=3.3.3; \
            expected_gost_sha=2c79c7675894cfd5849d646f037dc82e4278cd43439e3e0b0160fdf112269564; \
            expected_gost_commit=3d514c57230bfa524aa89087da5580b314f1cd36 ;; \
        v2) expected_gost_version=2.12.0; \
            expected_gost_sha=ed575807b0490411670556d4471338f418c326bb1ffe25f52977735012851765; \
            expected_gost_commit=91e12c44284163559e40cc142329409222cdd95e ;; \
        *) echo "unsupported GOST_LINE: ${GOST_LINE}" >&2; exit 1 ;; \
      esac; \
      test "${GOST_VERSION}" = "${expected_gost_version}"; \
      test "${GOST_SOURCE_SHA256}" = "${expected_gost_sha}"; \
      test "${GOST_SOURCE_COMMIT}" = "${expected_gost_commit}"; \
      test "$(/usr/local/bin/gost -V 2>&1)" = "gost ${GOST_VERSION} (go1.27.5 linux/${TARGETARCH})"; \
    fi; \
    ldconfig; \
    openssl version | grep -E '^OpenSSL 3\.[5-9]\.'; \
    openssl list -signature-algorithms | grep -F 'ML-DSA-44'; \
    ldd /usr/sbin/kresd | grep -E 'libknot\.so\.17 => /lib/'; \
    ldd /usr/sbin/kresd | grep -E 'libzscanner\.so\.5 => /lib/'; \
    ldconfig -p > /tmp/ldconfig.txt; \
    libknot_path="$(awk '/libknot\.so\.17/ {print $NF; exit}' /tmp/ldconfig.txt)"; \
    rm -f /tmp/ldconfig.txt; \
    ldd "${libknot_path}" | grep -E 'libcrypto\.so\.3.*=> /lib/'; \
    if ldd -r /usr/sbin/kresd 2>&1 | grep -F 'undefined symbol'; then exit 1; fi; \
    if ldd -r /lib/libkres.so.9 2>&1 | grep -F 'undefined symbol'; then exit 1; fi; \
    chmod 0755 /usr/local/bin/brktun /usr/local/bin/dnsproxy /usr/local/bin/knot-healthcheck.py /usr/local/bin/dnsproxy-doh-healthcheck.py /healthcheck/*.sh; \
    /usr/bin/knot-resolver --version | grep -Fx '6.5.1'; \
    /usr/local/bin/dnsproxy --version | grep -F "${DNSPROXY_VERSION}"; \
    if [ "${INCLUDE_HEV}" = "true" ]; then \
      hev_rev="$(printf '%s' "${HEV_SOURCE_COMMIT}" | cut -c1-7)"; \
      { /usr/local/bin/hev-socks5-server --version || true; } | grep -Fx "Version: ${HEV_VERSION} ${hev_rev}"; \
    fi; \
    useradd --create-home --shell /bin/bash warp; \
    printf '%s\n' \
      "Cmnd_Alias WDNS_STUB_NET = /usr/sbin/ip link show dummy0, \\" \
      "  /usr/sbin/ip link add dummy0 type dummy, \\" \
      "  /usr/sbin/ip -o addr show dummy0, \\" \
      "  /usr/sbin/ip addr add 10.53.0.1/32 dev dummy0, \\" \
      "  /usr/sbin/ip link set dummy0 up, \\" \
      "  /usr/sbin/ip link del dummy0" \
      "Cmnd_Alias WDNS_STEER = /usr/local/bin/wdns-install-resolv /tmp/wdns-resolv-* /etc/resolv.conf" \
      "Cmnd_Alias WDNS_LOCAL_EGRESS = /usr/local/bin/wdns-install-egress /tmp/wdns-egress-* /etc/wdns/egress.nft, /usr/local/bin/wdns-install-egress /tmp/wdns-egress-* /etc/wdns/egress-wg.nft" \
      "Cmnd_Alias WDNS_ROUTE = /usr/sbin/ip route replace default via *, /usr/sbin/ip route replace * via *" \
      "Cmnd_Alias WDNS_EGRESS = /usr/sbin/nft -f /etc/wdns/egress.nft, \\" \
      "  /usr/sbin/nft -f /etc/wdns/bootstrap.nft, \\" \
      "  /usr/sbin/nft list table inet wdns_egress, \\" \
      "  /usr/sbin/nft -j list table inet cloudflare-warp" \
      "Cmnd_Alias WDNS_DBUS = /usr/bin/dbus-daemon --nofork --config-file=/usr/share/dbus-1/system.conf, \\" \
      "  /bin/rm -f /run/dbus/system_bus_socket, \\" \
      "  /bin/rm -f /run/dbus/pid" \
      "Cmnd_Alias WDNS_WARP = /usr/bin/warp-svc --accept-tos, \\" \
      "  /bin/cat /var/lib/cloudflare-warp/reg.json" \
      "Cmnd_Alias WDNS_WG = /usr/sbin/ip link add wg0 type wireguard, \\" \
      "  /usr/bin/wg setconf wg0 /run/wg/wg0-setconf.conf, \\" \
      "  /usr/bin/wg set wg0 fwmark 1001, \\" \
      "  /usr/sbin/ip link set wg0 up, \\" \
      "  /usr/sbin/ip link del wg0, \\" \
      "  /usr/sbin/ip link show wg0, \\" \
      "  /usr/local/bin/wdns-wg-setup --dns-only, \\" \
      "  /usr/local/bin/wdns-wg-setup --verify, \\" \
      "  /usr/local/bin/wdns-wg-setup --teardown, \\" \
      "  /usr/local/bin/wdns-wg-setup --status, \\" \
      "  /usr/sbin/nft -f /etc/wdns/bootstrap-wg.nft, \\" \
      "  /usr/sbin/nft -f /etc/wdns/egress-wg.nft, \\" \
      "  /usr/local/bin/wdns-wg-setup --transport-up, \\" \
      "  /usr/local/bin/wdns-wg-setup --transport-teardown, \\" \
      "  /usr/bin/wg show wg0 latest-handshakes, \\" \
      "  /usr/sbin/nft -f /etc/wdns/egress-wgonly.nft, \\" \
      "  /usr/sbin/nft -f /etc/wdns/egress-none.nft" \
      "warp ALL=(root) NOPASSWD: WDNS_STUB_NET, WDNS_STEER, WDNS_LOCAL_EGRESS, WDNS_ROUTE, WDNS_EGRESS, WDNS_DBUS, WDNS_WARP, WDNS_WG" \
      > /etc/sudoers.d/warp; \
    chmod 0440 /etc/sudoers.d/warp; \
    visudo -q -c -f /etc/sudoers.d/warp; \
    template=/usr/lib/python3/dist-packages/knot_resolver/controller/supervisord/supervisord.conf.j2; \
    test -f "$template"; \
    chown warp:warp "$template"; \
    mkdir -p /run/dbus /run/knot-resolver /run/dnsproxy /run/wg /run/wdns /var/cache/knot-resolver; \
    chown warp:warp /run/wg /run/wdns /run/knot-resolver /run/dnsproxy /var/cache/knot-resolver; \
    if [ "${INCLUDE_WARP}" = "true" ]; then \
      mkdir -p /var/lib/cloudflare-warp; \
      chown warp:warp /var/lib/cloudflare-warp; \
    fi; \
    rm -rf /tmp/gost.tar.gz /tmp/gost
# hadolint ignore=DL3066
USER warp

# Application defaults live in code (internal/config) and shell fallbacks,
# not here: the image carries no app-level ENV so config.yaml / compose is
# the only override layer besides code.

FROM warp-gost AS final
ARG IMAGE_VARIANT=full
ARG INCLUDE_WARP=true
ARG INCLUDE_GOST=true
ARG INCLUDE_HEV=true
ARG WARP_VERSION=2026.9.3927.0
LABEL org.opencontainers.image.variant="${IMAGE_VARIANT}"
LABEL org.opencontainers.image.include-warp="${INCLUDE_WARP}"
LABEL org.opencontainers.image.include-gost="${INCLUDE_GOST}"
LABEL org.opencontainers.image.include-hev="${INCLUDE_HEV}"
LABEL org.opencontainers.image.warp-version="${WARP_VERSION}"
ARG GOST_VERSION=3.3.3
ARG GOST_SOURCE_SHA256=2c79c7675894cfd5849d646f037dc82e4278cd43439e3e0b0160fdf112269564
ARG GOST_SOURCE_COMMIT=3d514c57230bfa524aa89087da5580b314f1cd36
ARG GOST_DEP_COMPRESS=1.20.2
ARG GOST_DEP_QUIC_GO=0.63.0
ARG GOST_DEP_X_CRYPTO=0.60.0
ARG GOST_DEP_X_NET=0.64.0
ARG GOST_DEP_X_TEXT=0.44.0
ARG GOST_DEP_EDWARDS25519=absent
ARG GOST_DEP_WEBSOCKET=1.5.4-0.20240701034025-d67f41855da4
HEALTHCHECK --interval=10s --timeout=10s --start-period=60s --retries=2 \
  CMD ["/healthcheck/index.sh"]

# The Go controller is the sole runtime supervisor and PID 1.
ENTRYPOINT ["/usr/local/bin/brktun"]

# Installation & Configuration Guide

This guide walks through building the images locally and setting up every
supported `brktun` configuration: standalone gateway modes (all 5 variants plus
the full image), DNS resolvers, optional HFP hot/cold failover, local network
bypass, and operational verification.

> **No prebuilt OCI images are published by this repository.** You build the
> component images and runtime image locally from the Dockerfiles in this
> repository.

---

## 1. Prerequisites

- **OS:** Linux host (`amd64` or `arm64`) with `/dev/net/tun`, `nftables`, and
  WireGuard kernel support.
- **Container runtime:** Docker Engine with Docker Compose v2 (`docker compose`)
  and Docker Buildx.
- **Container privileges:** The gateway container requires `MKNOD`,
  `AUDIT_WRITE`, `NET_ADMIN`, and `SYS_TIME` capabilities plus
  `net.ipv4.conf.all.src_valid_mark=1` and `net.ipv6.conf.all.disable_ipv6=0`.
- **Network access during build:** Internet access is needed on the build host
  to fetch pinned upstream archives (Knot DNS, AdGuard dnsproxy, GOST, Hev, and
  optionally Cloudflare WARP).

Clone the repository and enter its root directory before running the commands
below.

---

## 2. Build the Local Images

### 2.1 Build the raw component images

Build the four component images first. These are consumed locally by
`Dockerfile` and `Dockerfile.release`:

```sh
docker build -f Dockerfile.base -t brktun-base:local .
docker build -f Dockerfile.gost -t brktun-gost:local .
docker build -f Dockerfile.hev  -t brktun-hev:local  .
docker build -f Dockerfile.warp -t brktun-warp:local .
```

> **Note on Cloudflare WARP:** `Dockerfile.warp` downloads the pinned
> `cloudflare-warp` `.deb` package from Cloudflare's official repository. Review
> [licenses/cloudflare-warp/NOTICE.md](licenses/cloudflare-warp/NOTICE.md)
> before building or using WARP. If you only want WireGuard variants without
> downloading WARP, you can skip `Dockerfile.warp` and pass
> `--build-arg WARP_IMAGE=scratch` when building `wg-*` variants below.

### 2.2 Build the main gateway image (`full`)

The `full` image includes WARP, WireGuard tools, GOST, Hev, Knot Resolver, and
AdGuard dnsproxy (default runtime profile: WARP + GOST):

```sh
docker build -f Dockerfile -t brktun:local .
```

*(Alternative: `Dockerfile.release` builds the Knot DNS base stage inline and
only requires `brktun-gost:local`, `brktun-hev:local`, and `brktun-warp:local`.)*

### 2.3 Build a trimmed variant image (optional)

Instead of `full`, you can build any of the 5 trimmed variants. Every variant
always includes WireGuard tools, Knot Resolver, dnsproxy, and the internal DNS
stub; the build arguments control whether WARP, GOST, and Hev are packaged:

| Variant | `INCLUDE_WARP` | `INCLUDE_GOST` | `INCLUDE_HEV` | Default proxy |
| --- | :---: | :---: | :---: | --- |
| `warp-gost` | `true` | `true` | `false` | GOST (`:1080`) |
| `warp-hev` | `true` | `false` | `true` | Hev (`:1081`) |
| `wg-gost` | `false` | `true` | `false` | GOST (`:1080`) |
| `wg-hev` | `false` | `false` | `true` | Hev (`:1081`) |
| `wg-gost-hev` | `false` | `true` | `true` | Hev (`:1081`), switchable to GOST |

Because `Dockerfile` still resolves all component stage references
(`GOST_IMAGE`, `HEV_IMAGE`, `WARP_IMAGE`), either build all component images in
Step 2.1 or pass `--build-arg <UNUSED>_IMAGE=scratch` for omitted components.

Examples:

```sh
# warp-gost
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=warp-gost \
  --build-arg INCLUDE_WARP=true \
  --build-arg INCLUDE_GOST=true \
  --build-arg INCLUDE_HEV=false \
  --build-arg HEV_IMAGE=scratch \
  -t brktun:warp-gost .

# warp-hev
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=warp-hev \
  --build-arg INCLUDE_WARP=true \
  --build-arg INCLUDE_GOST=false \
  --build-arg INCLUDE_HEV=true \
  --build-arg GOST_IMAGE=scratch \
  -t brktun:warp-hev .

# wg-gost
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=wg-gost \
  --build-arg INCLUDE_WARP=false \
  --build-arg INCLUDE_GOST=true \
  --build-arg INCLUDE_HEV=false \
  --build-arg WARP_IMAGE=scratch \
  --build-arg HEV_IMAGE=scratch \
  -t brktun:wg-gost .

# wg-hev
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=wg-hev \
  --build-arg INCLUDE_WARP=false \
  --build-arg INCLUDE_GOST=false \
  --build-arg INCLUDE_HEV=true \
  --build-arg WARP_IMAGE=scratch \
  --build-arg GOST_IMAGE=scratch \
  -t brktun:wg-hev .

# wg-gost-hev
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=wg-gost-hev \
  --build-arg INCLUDE_WARP=false \
  --build-arg INCLUDE_GOST=true \
  --build-arg INCLUDE_HEV=true \
  --build-arg WARP_IMAGE=scratch \
  -t brktun:wg-gost-hev .
```

### 2.4 Build the optional HFP failover frontend image

Required only if you plan to run the hot/cold failover stack
(`docker-compose.hfp.yml`):

```sh
docker build -f Dockerfile.hfp -t brktun-hfp:local .
```

---

## 3. Create Base Configuration

Create your local `config.yaml` from the example template:

```sh
cp config.yaml.example config.yaml
```

`config.yaml` is ignored by Git and mounted read-only at
`/etc/wdns/config.yaml`.

**Precedence order:**

1. Code and image-variant defaults
2. Values in `config.yaml`
3. Explicitly set container environment variables (highest priority)

Validate your configuration at any time before starting:

```sh
docker compose -f docker-compose.yml run --rm --no-deps warp config validate
docker compose -f docker-compose.yml run --rm --no-deps warp config effective
docker compose -f docker-compose.yml run --rm --no-deps warp components list
```

---

## 4. Deployment Scenarios

All Compose files bind published ports to `127.0.0.1` by default. Set
`LISTEN_BIND=<trusted-ip>` only if clients on another host need direct access.
**Neither GOST nor Hev enables SOCKS authentication by default.**

### 4.1 Full image — WARP + GOST (Default)

Uses `brktun:local` with Cloudflare WARP egress and GOST SOCKS5 on
`127.0.0.1:1080`:

```sh
docker compose -f docker-compose.yml up -d
docker compose -f docker-compose.yml logs -f warp
```

Useful WARP options in `config.yaml`:

- **Consumer vs Teams/Zero Trust:** Leave `warp.license_key: ""` for consumer
  WARP, or set your license key (never commit `config.yaml`). Persistent
  registration state is stored in `./data`.
- **Tunnel protocol (Consumer):** Set `warp.tunnel_protocol: MASQUE` (default)
  or `WireGuard`.
- **IPv4-only / IPv6-only:** Set `warp.ipv6_disable: true` **or**
  `warp.ipv4_disable: true` (mutually exclusive).
- **WARP WireGuard bootstrap (optional):** If WARP registration needs an
  initial WireGuard tunnel to reach Cloudflare, set
  `warp.wg_bootstrap_conf: "/run/wg/wg0.conf"` and uncomment
  `- ./wg0.conf:/run/wg/wg0.conf:ro` in `docker-compose.yml`.

### 4.2 Variant 1 — `warp-gost`

WARP transport with GOST SOCKS5 on `127.0.0.1:1080`:

```sh
docker compose -f docker-compose.yml -f docker-compose.warp-gost.yml up -d
```

*(To run this profile on the `full` image instead of `brktun:warp-gost`, prefix
with `BRKTUN_IMAGE=brktun:local`.)*

### 4.3 Variant 2 — `warp-hev`

WARP transport with Hev SOCKS5 (supports UDP-over-TCP) on `127.0.0.1:1081`:

```sh
docker compose -f docker-compose.yml -f docker-compose.warp-hev.yml up -d
```

### 4.4 Variant 3 — `wg-gost` (WireGuard-only + GOST)

Routes all container egress exclusively through `wg0` (no `warp-svc`), serving
GOST SOCKS5 on `127.0.0.1:1080`.

You can supply the WireGuard tunnel in **either** of two ways:

#### Option A: Mount `./wg0.conf` (default in the overlay)

Create `./wg0.conf` in wg-quick format (single `[Peer]`, `Endpoint` as a DNS
hostname or unicast IP literal; hook/routing directives such as `PreUp`,
`PostUp`, `PreDown`, `PostDown`, `Table`, `FwMark`, and `SaveConfig` are
rejected):

```ini
[Interface]
PrivateKey = <your-private-key>
Address = 10.64.0.2/32
MTU = 1324

[Peer]
PublicKey = <peer-public-key>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
```

Ensure the file is readable by the container's `warp` user (for example `0644`
on a restricted host directory, or matching UID/GID ownership), then start:

```sh
docker compose -f docker-compose.yml -f docker-compose.wg-gost.yml up -d
```

#### Option B: Inline WireGuard fields in `config.yaml`

Set `warp.enabled: false`, `wireguard.enabled: true`, and fill in
`wireguard.private_key`, `wireguard.address`, `wireguard.public_key`, and
`wireguard.endpoint` (plus optional `mtu`, `preshared_key`, `allowed_ips`,
`persistent_keepalive`) in `config.yaml`. When using inline fields, you can run
directly with `docker-compose.yml` (no `./wg0.conf` mount needed):

```sh
BRKTUN_IMAGE=brktun:wg-gost docker compose -f docker-compose.yml up -d
```

### 4.5 Variant 4 — `wg-hev` (WireGuard-only + Hev)

WireGuard-only egress with Hev SOCKS5 on `127.0.0.1:1081`. Prepare `./wg0.conf`
as in Step 4.4, then start:

```sh
docker compose -f docker-compose.yml -f docker-compose.wg-hev.yml up -d
```

### 4.6 Variant 5 — `wg-gost-hev` (WireGuard-only + Switchable GOST/Hev)

Bundles both GOST and Hev with WireGuard-only egress. **Exactly one** of
`GOST_ENABLED` or `HEV_ENABLED` must be `true` (enabling both or neither is
rejected at startup).

Prepare `./wg0.conf` as in Step 4.4, then choose your proxy:

```sh
# Default: Hev on 127.0.0.1:1081
docker compose -f docker-compose.yml -f docker-compose.wg-gost-hev.yml up -d

# Switch to GOST on 127.0.0.1:1080
GOST_ENABLED=true HEV_ENABLED=false \
  docker compose -f docker-compose.yml -f docker-compose.wg-gost-hev.yml up -d
```

### 4.7 Safe-disabled Mode (Deny-all Egress)

To keep the container running with all egress blocked (no tunnel, proxy, or
resolver), set in `config.yaml`:

```yaml
warp:
  enabled: false
wireguard:
  enabled: false
gost:
  enabled: false
hev:
  enabled: false
kresd:
  enabled: false
dnsproxy:
  enabled: false
```

---

## 5. DNS Resolver Configuration

DNS resolver modes are mutually exclusive (`kresd.enabled` and
`dnsproxy.enabled` cannot both be `true`). Host DNS port `5335` (`udp`/`tcp`)
only serves external queries when either Knot Resolver or AdGuard dnsproxy is
enabled.

### 5.1 Stub-only (Default)

Both `kresd.enabled` and `dnsproxy.enabled` are `false`. The internal
forwarding stub on `10.53.0.1:53` resolves queries for GOST/Hev and internal
probes using Cloudflare (`1.1.1.1:53`, `1.0.0.1:53`) or custom upstreams:

```yaml
dns:
  upstreams:
    - 1.1.1.1
    - 9.9.9.9
```

### 5.2 Knot Resolver (Recursive DNSSEC + ML-DSA-44)

Enable Knot Resolver in `config.yaml`:

```yaml
kresd:
  enabled: true
  listen_interfaces:
    - eth0
```

- **Default config:** Automatically uses the image-bundled
  `/usr/share/brktun/defaults/knot/config.yaml`.
- **Custom config:** Uncomment the `KNOT_CONFIG_PATH` mount in
  `docker-compose.yml` and edit `./knot/config.yaml` (or pass
  `KNOT_CONFIG_PATH=./my-knot.yaml`).
- **DNSSEC canary:** `dnssec.canary_readiness` defaults to `report` (visible on
  `/status`). Set `enforce` (requires `kresd.enabled: true` and
  `readiness.enabled: true`) to make `/readyz` fail on broken DNSSEC validation.
  In air-gapped networks, set `dnssec.canary_positive_name` and
  `dnssec.canary_negative_name` to locally served zones.

### 5.3 AdGuard dnsproxy (DoH / DoT / DoQ / UDP)

Enable `dnsproxy` in `config.yaml`:

```yaml
dnsproxy:
  enabled: true
  listen_interfaces:
    - eth0
```

- **Default config:** Automatically uses the image-bundled
  `/usr/share/brktun/defaults/dnsproxy/config.yaml` (Cloudflare DoH over IP
  literals `https://1.1.1.1/dns-query` and `https://1.0.0.1/dns-query`).
- **Custom config:** Uncomment the `DNSPROXY_CONFIG_PATH` mount in
  `docker-compose.yml` and edit `./dnsproxy/config.yaml` (or pass
  `DNSPROXY_CONFIG_PATH=./my-dnsproxy.yaml`).

---

## 6. Optional HFP Hot/Cold Failover Stack

The HFP stack runs two isolated backend gateways (`hot` and `cold`) behind the
unprivileged `brk-hfp` SOCKS5 TCP CONNECT failover frontend on
`127.0.0.1:11082`.

### 6.1 WARP + GOST Failover Stack

1. Ensure `brktun:local` and `brktun-hfp:local` are built (Steps 2.2 and 2.4).
2. Create the HFP frontend configuration:

   ```sh
   cp hfp.config.yaml.example hfp.config.yaml
   ```

3. Start the stack:

   ```sh
   docker compose -f docker-compose.hfp.yml up -d
   ```

### 6.2 WireGuard + Hev Failover Stack

1. Ensure `brktun:wg-hev` (or `brktun:local`) and `brktun-hfp:local` are built.
2. Create `hfp.config.yaml` from `hfp.config.yaml.example` and update the
   backend ports from `1080` to Hev's port `1081`:
   `primary: hot:1081` and `standby: cold:1081`.
3. Provide two separate WireGuard tunnel files in the repository root:
   `./hot-wg0.conf` and `./cold-wg0.conf` (readable by the container `warp`
   user).
4. Start the stack with the overlay:

   ```sh
   BRKTUN_IMAGE=brktun:wg-hev \
     docker compose -f docker-compose.hfp.yml -f docker-compose.hfp.wg-hev.yml up -d
   ```

### 6.3 Laboratory vs Production HFP Calibration

`hfp.config.yaml.example` sets `lab_uncalibrated: true` for quick testing. For
production dual-path deployments, set `lab_uncalibrated: false` and configure:

- `calibration_revision`
- `time_zone` and `peak_window`
- `quiet_primary_timing`, `quiet_standby_timing`, `peak_primary_timing`,
  `peak_standby_timing` (`[min, initial, max, reserve]`)
- Optionally enable `failover.probe` with two independent HTTPS targets on
  different providers/ASNs.

---

## 7. Local Network Bypass & Custom Routing

By default, nftables enforces strict tunnel-only egress. To allow specific
private destinations or local DNS servers outside the tunnel, configure
`local_network` in `config.yaml` (only RFC1918, `100.64.0.0/10`, and `fc00::/7`
are accepted):

```yaml
local_network:
  cidrs:
    - 192.168.1.0/24
  dns:
    - 192.168.1.1
  domains:
    - home.arpa
```

For custom container gateways or static routes, configure `routing`:

```yaml
routing:
  default_gateway: "172.20.0.1"
  extra_routes:
    - "10.20.0.0/16 via 172.20.0.2"
```

---

## 8. Verification & Operations

### 8.1 Test SOCKS5 proxies

```sh
# GOST (default standalone)
curl --socks5-hostname 127.0.0.1:1080 https://cloudflare.com/cdn-cgi/trace

# Hev (warp-hev / wg-hev / wg-gost-hev)
curl --socks5-hostname 127.0.0.1:1081 https://cloudflare.com/cdn-cgi/trace

# HFP failover frontend
curl --socks5-hostname 127.0.0.1:11082 https://cloudflare.com/cdn-cgi/trace
```

### 8.2 Test DNS (when `kresd` or `dnsproxy` is enabled)

```sh
dig @127.0.0.1 -p 5335 cloudflare.com A
```

### 8.3 Inspect internal readiness & status endpoints

Port `8081` is internal-only and not published to the host. Query it inside the
container:

```sh
docker exec brktun curl -fsS http://127.0.0.1:8081/readyz
docker exec brktun curl -fsS http://127.0.0.1:8081/status
docker exec brktun curl -fsS http://127.0.0.1:8081/deepz
```

### 8.4 Change log level without restarting

Write a single level word (`debug`, `info`, `warn`, `error`) to
`data/log-level` on the host; remove the file to revert to the startup level:

```sh
echo debug > data/log-level
rm -f data/log-level
```

---

## 9. Common Troubleshooting

| Symptom | Cause & Fix |
| --- | --- |
| `pull access denied for brktun-base` during `docker build` | Build the raw component images locally first (Step 2.1), or pass `--build-arg <UNUSED>_IMAGE=scratch` for omitted components. |
| `E_CONFIG_CONFLICT: wg-gost-hev requires exactly one of GOST_ENABLED or HEV_ENABLED` | Enable only one proxy (`GOST_ENABLED=true HEV_ENABLED=false` or `GOST_ENABLED=false HEV_ENABLED=true`). |
| Startup rejected: both transports or both resolvers enabled | `warp.enabled` and `wireguard.enabled` are mutually exclusive; `kresd.enabled` and `dnsproxy.enabled` are mutually exclusive. |
| WireGuard startup fails reading `/etc/wireguard/wg0.conf` | Ensure `./wg0.conf` exists before starting, is readable by the container `warp` user, has a single `[Peer]`, and contains no hook/routing directives (`PreUp`, `PostUp`, `Table`, `FwMark`, `SaveConfig`). |
| `docker compose` fails with `pull_policy: never` | Build the target image tag first (`brktun:local`, `brktun:<variant>`, `brktun-hfp:local`) or set `BRKTUN_IMAGE` / `BRKTUN_HFP_IMAGE` to an existing local tag. |

# brktun

brktun is a Linux network gateway that supervises Cloudflare WARP or a
user-configured WireGuard tunnel, DNS services, and SOCKS proxies. Its Go
controller runs as PID 1 in a container and manages service lifecycles,
network policy, health checks, and recovery.

The default full-image configuration selects WARP and GOST. An optional,
separate failover frontend can route new SOCKS connections between two
backend gateways.

## Features

- **Transport selection:** Cloudflare WARP, WireGuard-only egress, or a
  safe-disabled mode with deny-all egress. WARP and WireGuard-only cannot be
  enabled together.
- **DNS options:** an internal forwarding stub, optional Knot Resolver for
  recursive DNS, or optional AdGuard dnsproxy. Knot and dnsproxy are mutually
  exclusive; both are disabled in the example configuration.
- **Proxy options:** GOST and an optional independent Hev SOCKS5 server. Hev
  supports its UDP-over-TCP extension and listens on loopback by default.
- **Operational monitoring:** internal HTTP readiness and status endpoints,
  transport probes, DNSSEC canaries, structured logs, and supervised recovery.
- **Network policy:** nftables-based egress controls, with explicit opt-in
  exceptions for supported local networks and DNS servers.
- **Optional standby:** a separate frontend with two backend paths and
  health-informed preference for new SOCKS TCP CONNECT requests.

## Technology stack

The gateway is written in Go and built for Linux. Container images combine the
controller with selected components, including Cloudflare WARP, WireGuard
tools, GOST, Hev, Knot Resolver, and dnsproxy. Docker and Docker Compose provide
the supplied build and deployment configurations. Bash and Python support
health checks and privileged helpers. The root Go module is defined in `go.mod`.

## Architecture

The controller loads configuration and image capabilities, validates the
selected components, establishes network policy, and supervises the transport,
DNS, and proxy services. During WARP startup, the internal DNS stub supports
bootstrap; when Knot is enabled and proves recursion, resolver steering can
move to Knot. The stub is a forwarding service, not a caching recursive
resolver.

```mermaid
flowchart LR
    Client[SOCKS client] -->|SOCKS5| Proxy[GOST or Hev]
    Proxy -->|name lookup| DNS[DNS path]
    DNS -->|forwarding| Stub[Internal DNS stub]
    DNS -. optional DNS resolver .-> Resolver["Knot Resolver (recursive) or dnsproxy (DoH/DoT/DoQ)"]
    Stub --> Policy
    Resolver --> Policy
    Proxy -->|outbound traffic| Policy[nftables egress policy]
    Policy --> Transport{Selected transport}
    Transport -->|WARP mode| WARP[Cloudflare WARP]
    Transport -->|WireGuard-only mode| WG[WireGuard wg0]
    Transport -->|both disabled| Deny[Deny all]
    Controller["Go controller · PID 1"] -. supervises .-> Proxy
    Controller -. configures .-> DNS
    Controller -. applies .-> Policy
    Controller -. starts and monitors .-> Transport
```

The controller supervises the runtime components and applies the egress policy;
DNS is served by the stub, with Knot Resolver (recursive DNSSEC) or AdGuard
dnsproxy (DoH/DoT/DoQ/UDP) as an optional resolver path. Both proxy and DNS
egress pass through the nftables egress policy into the selected transport.
WARP and WireGuard-only are mutually exclusive. The optional standby frontend
is a separate service and is not shown here.

### Optional HFP failover frontend

HFP is a separate frontend: it reads health observations from both gateways
and routes new SOCKS5 TCP CONNECT requests to the preferred backend. It does not
sit inside the brktun controller or migrate established connections.

```mermaid
flowchart LR
    Client[SOCKS client] -->|new connection| HFP[HFP frontend]
    HFP -. polls health .-> HotHealth["Hot /hfpz"]
    HFP -. polls health .-> ColdHealth["Cold /hfpz"]
    HFP -->|preferred route| Hot[Hot brktun gateway]
    HFP -->|failover route| Cold[Cold brktun gateway]
    Hot --> HotTransport[Selected transport]
    Cold --> ColdTransport[Selected transport]
```

| Transport | Configuration | Behavior |
| --- | --- | --- |
| WARP | `warp.enabled: true`, `wireguard.enabled: false` | WARP provides egress; this is the full-image default. |
| WireGuard-only | `warp.enabled: false`, `wireguard.enabled: true` | A configured `wg0` tunnel provides egress without WARP. |
| Safe-disabled | Both disabled | Deny-all egress; the gateway does not provide normal proxy service. |

Transport selection is made at startup. Enabling both transports is rejected;
this is not automatic failover between WARP and WireGuard. The separate standby
frontend selects between backend gateways instead. It supports TCP CONNECT,
not SOCKS UDP ASSOCIATE or Hev UDP-over-TCP, and does not migrate established
sessions.

## Project structure

| Path | Purpose |
| --- | --- |
| `cmd/brktun/` | Gateway entry point, configuration inspection, and readiness server. |
| `cmd/standby/`, `cmd/hfp/`, `cmd/standby-notify/` | Optional standby / HFP failover frontend and notification helpers. |
| `internal/config/` | Configuration parsing and validation. |
| `internal/runtime/` | Controller, transports, DNS, proxies, network paths, and supervision. |
| `nft/` | Firewall policy files. |
| `healthcheck/` | Image health-check scripts. |
| `knot/`, `dnsproxy/`, `gost/` | Resolver and proxy configuration, patches, or pinned dependency inputs. |
| `licenses/` | Third-party licenses, notices, and upstream references. |
| `scripts/privileged/` | Privileged helper scripts bundled into the image. |

## Prerequisites

For the supplied container deployment, use a Linux host with Docker Compose,
`/dev/net/tun`, and support for the requested network capabilities, sysctls,
routing, and nftables operations. The base Compose file grants `MKNOD`,
`AUDIT_WRITE`, `NET_ADMIN`, and `SYS_TIME`; review these permissions for your
host before deployment.

WARP requires registration and connectivity to Cloudflare. WireGuard requires
a reachable peer and operator-provided tunnel configuration. Resolver and
health probes also require access to their configured upstreams and targets.

For local Go development, use the version declared in `go.mod`. Image builds
require Docker Buildx and access to the pinned image and source inputs unless
those inputs are already available locally.

## Installation and setup

For a complete, step-by-step installation guide covering every image variant,
WireGuard setup, DNS resolver mode, HFP failover stack, and troubleshooting,
see [INSTALL.md](INSTALL.md).

1. If you do not already have a local configuration, create one and review it
   before starting:

   ```sh
   test -e config.yaml || cp config.yaml.example config.yaml
   ```

   The Compose bind mount requires this file. It can contain secrets and is
   ignored by Git; protect it and the persistent WARP state in `data/` from
   unauthorized access.

2. Build the required component images and main image locally (see
   [Build and deployment](#build-and-deployment) below). No prebuilt OCI images
   are published by this repository.

3. Review `docker-compose.yml`, especially its capabilities, volumes, image,
   and published ports. The base file uses the locally built image
   `brktun:local` (override with `BRKTUN_IMAGE`). By default, it binds TCP port
   `1080` for GOST and TCP/UDP port `5335` for DNS to `127.0.0.1` (override
   with `LISTEN_BIND`). The example GOST listener has no authentication; only
   expose it on a trusted interface if remote access is intended.

4. Validate the configuration and start the base Compose service:

   ```sh
   docker compose -f docker-compose.yml run --rm --no-deps warp config validate
   docker compose -f docker-compose.yml up -d
   docker compose -f docker-compose.yml logs -f warp
   ```

5. To stop the base service:

   ```sh
   docker compose -f docker-compose.yml down
   ```

Publishing DNS does not enable an external DNS resolver: enable Knot or
dnsproxy if clients need DNS on that port.

### Resolver configuration

Enable either `kresd.enabled` or `dnsproxy.enabled` in `config.yaml`, not both.
By default, the runtime uses the image-bundled copies at
`/usr/share/brktun/defaults/knot/config.yaml` and
`/usr/share/brktun/defaults/dnsproxy/config.yaml`. To override either resolver
configuration from the host, uncomment the corresponding read-only mount in
`docker-compose.yml` (and optionally set `KNOT_CONFIG_PATH` or
`DNSPROXY_CONFIG_PATH`):

```sh
KNOT_CONFIG_PATH=./local/knot-config.yaml \
  docker compose -f docker-compose.yml up -d
```

Review upstreams and interface settings in `knot/config.yaml` and
`dnsproxy/config.yaml` for your deployment.

### WireGuard-only setup

Set `warp.enabled: false` and `wireguard.enabled: true`, then either provide
the inline WireGuard fields described in `config.yaml.example` or mount a
wg-quick-style file read-only at `/etc/wireguard/wg0.conf`. The file must be
readable by the container's `warp` user. One peer with a DNS hostname or unicast
IP-literal endpoint is supported; hook commands and controller-managed routing
and mark directives are rejected. Keep private and preshared keys secret.

WARP's optional WireGuard bootstrap uses a different path,
`/run/wg/wg0.conf`; it is not the WireGuard-only transport configuration.

## Configuration

Defaults come from the application and image profile; YAML overrides defaults,
and explicitly set environment variables override YAML. The example file
lists the available groups and their intended values. Image variants can omit
components, so enable only services present in the chosen image. Selected
environment variables include:

| Setting | Purpose |
| --- | --- |
| `WARP_ENABLED`, `WIREGUARD_ENABLED` | Select the egress transport. |
| `WARP_LICENSE_KEY` | Optional WARP license; treat it as a secret. |
| `WG_BOOTSTRAP_CONF` | Optional WireGuard bootstrap for WARP, not WireGuard-only mode. |
| `KRESD_ENABLED`, `DNSPROXY_ENABLED` | Select an optional external-facing DNS resolver. |
| `WDNS_DNS_UPSTREAMS` | Configure upstreams for the internal DNS stub. |
| `GOST_ENABLED`, `GOST_ARGS` | Enable and configure GOST. |
| `HEV_ENABLED`, `HEV_LISTEN_ADDRESS` | Enable Hev and select its listening address. |
| `READINESS_ENABLED` | Enable the internal readiness HTTP server. |
| `WDNS_LOCAL_CIDRS`, `WDNS_LOCAL_DNS`, `WDNS_LOCAL_DOMAINS` | Configure explicit local-network and DNS exceptions. |

See `config.yaml.example` and `internal/config/` for the complete schema,
environment mappings, defaults, and validation. Do not commit configuration
files, keys, registration state, or credentials.

## Usage and health endpoints

Inspect the configuration using the same Compose files and image used for the
deployment:

```sh
docker compose -f docker-compose.yml run --rm --no-deps warp config effective
docker compose -f docker-compose.yml run --rm --no-deps warp components list
docker compose -f docker-compose.yml run --rm --no-deps warp version
```

`config effective` redacts secrets, but its output can still contain
operational details; review it before sharing. Component inspection reports
the configured plan, not live service health.

When enabled, the internal HTTP server listens on port `8081`. The base Compose
file uses `/readyz` for its health check and does not publish that port on the
host. The endpoints accept GET and HEAD:

| Endpoint | Purpose |
| --- | --- |
| `/livez`, `/healthz` | Liveness. |
| `/readyz` | Readiness. |
| `/deepz` | Deep readiness checks. |
| `/status` | Runtime status, including DNSSEC canary information. |
| `/hev/readyz` | Hev readiness. |
| `/hfpz` | Health observations used by the optional standby frontend. |

These are operational endpoints, not a general-purpose application API. Keep
them and unauthenticated proxy listeners off untrusted networks.

The DNSSEC canary is informational by default. Enforcing it requires Knot and
readiness to be enabled. Air-gapped deployments must provide suitable local
positive and deliberately broken negative canary names if they enforce it.

### Failover

The optional stack in `docker-compose.hfp.yml` starts two backends and a
standby frontend. Create `hfp.config.yaml` from `hfp.config.yaml.example`
before starting it; it is separate from the backend `config.yaml`. The stack
defaults to binding the frontend on host loopback port `11082`. Its default
uncalibrated mode is for laboratory use; review the calibration and deployment
requirements before production use.
The `docker-compose.hfp.wg-hev.yml` overlay provides a WireGuard and Hev backend
variant; set `primary: hot:1081` and `standby: cold:1081` in `hfp.config.yaml`
and supply separate tunnel configuration files (`./hot-wg0.conf` and `./cold-wg0.conf`).

## Build and deployment

This repository distributes source code and Docker build recipes only; no
prebuilt OCI images are hosted or embedded. Build the raw component images
locally first, then build the main `brktun` image (and optional `brktun-hfp`
image):

```sh
# 1. Build the raw component images locally
docker build -f Dockerfile.base -t brktun-base:local .
docker build -f Dockerfile.gost -t brktun-gost:local .
docker build -f Dockerfile.hev  -t brktun-hev:local  .
docker build -f Dockerfile.warp -t brktun-warp:local .

# 2. Build the main runtime image from the local component images
docker build -f Dockerfile -t brktun:local .

# (Optional) Build the standalone HFP / standby frontend image
docker build -f Dockerfile.hfp -t brktun-hfp:local .
```

To build a trimmed variant, pass the component build arguments (note:
`Dockerfile` and `Dockerfile.release` still resolve `GOST_IMAGE`, `HEV_IMAGE`,
and `WARP_IMAGE` stages even when a component is excluded, so build the local
component images first or point unused `*_IMAGE` args to `scratch`):

| Variant | Build args (`WARP` / `GOST` / `HEV`) | Compose overlay |
| --- | --- | --- |
| `warp-gost` | `true` / `true` / `false` | `docker compose -f docker-compose.yml -f docker-compose.warp-gost.yml up -d` |
| `warp-hev` | `true` / `false` / `true` | `docker compose -f docker-compose.yml -f docker-compose.warp-hev.yml up -d` |
| `wg-gost` | `false` / `true` / `false` | `docker compose -f docker-compose.yml -f docker-compose.wg-gost.yml up -d` |
| `wg-hev` | `false` / `false` / `true` | `docker compose -f docker-compose.yml -f docker-compose.wg-hev.yml up -d` |
| `wg-gost-hev` | `false` / `true` / `true` | `docker compose -f docker-compose.yml -f docker-compose.wg-gost-hev.yml up -d` |

Example build for `wg-hev`:

```sh
docker build -f Dockerfile \
  --build-arg IMAGE_VARIANT=wg-hev \
  --build-arg INCLUDE_WARP=false \
  --build-arg INCLUDE_GOST=false \
  --build-arg INCLUDE_HEV=true \
  -t brktun:wg-hev .
```

Each variant overlay also works with the full image by setting
`BRKTUN_IMAGE=brktun:local`. For `wg-gost-hev`, Hev is enabled by default and
exactly one of `GOST_ENABLED` or `HEV_ENABLED` must be `true`.

Alternatively, `Dockerfile.release` builds the Knot base stage inline and only
requires `brktun-gost:local`, `brktun-hev:local`, and `brktun-warp:local`.

## License

The project is licensed under the [MIT License](LICENSE). Third-party
components are subject to their respective licenses; see
[third-party notices](licenses/THIRD_PARTY_NOTICES.md). In particular,
GitHub source releases contain code and build recipes only; they do not include
OCI images or the Cloudflare WARP package. `Dockerfile.warp` downloads WARP
from Cloudflare's official package repository when a user builds an image.
Users who build or publish images containing WARP must independently comply
with Cloudflare's terms; see the [WARP notice](licenses/cloudflare-warp/NOTICE.md).

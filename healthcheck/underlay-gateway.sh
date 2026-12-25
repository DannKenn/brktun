#!/bin/sh
# Fails unless the default route that warp-svc uses (lowest metric, physical
# interface) goes via WARP_UNDERLAY_GATEWAY. The firewall drops the underlay
# otherwise; this names the cause.
set -eu

exec python3 - "${WDNS_PROC_NET_ROUTE:-/proc/net/route}" "${WARP_UNDERLAY_GATEWAY:?}" <<'PY'
import ipaddress
import sys

path, raw = sys.argv[1], sys.argv[2].strip()


def unhealthy(reason: str) -> None:
    print("healthcheck: underlay gateway: " + reason, file=sys.stderr)
    sys.exit(1)


try:
    want = ipaddress.IPv4Address(raw)
    with open(path, encoding="ascii") as handle:
        rows = [line.split() for line in handle][1:]
    defaults = [
        (int(row[6]), ipaddress.IPv4Address(int(row[2], 16).to_bytes(4, "little")), row[0])
        for row in rows
        if len(row) >= 8
        and row[1] == row[7] == "00000000"
        and int(row[3], 16) & 1
        and row[0] not in ("lo", "dummy0", "CloudflareWARP")
    ]
except (OSError, ValueError) as exc:
    unhealthy("cannot evaluate (%s)" % type(exc).__name__)
if not defaults:
    unhealthy("no IPv4 default route, expected via %s" % want)
_, got, device = min(defaults, key=lambda entry: entry[0])
if got != want:
    unhealthy("default route is via %s on %s, not the pinned WARP_UNDERLAY_GATEWAY %s" % (got, device, want))
PY

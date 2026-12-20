#!/bin/sh
# WireGuard interface and peer health. Reads the sudoers-pinned, read-only
# `wdns-wg-setup --status` snapshot (the same helper verb the controller
# uses) and requires wg0 present with a FRESH peer handshake. Prints
# "<rx_bytes> <tx_bytes>" on success so callers can prove that a probe moved
# bytes through the tunnel. Exit 1 with the reason on stderr otherwise.
set -eu

raw_max_age=${WDNS_WG_HANDSHAKE_MAX_AGE:-180}
case "${raw_max_age}" in
'' | *[!0-9ms]*)
	printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
	exit 1
	;;
*[!0-9]*)
	case "${raw_max_age}" in
	*m*m* | *s*s* | *s*m*)
		printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
		exit 1
		;;
	*m*s)
		mins=${raw_max_age%%m*}
		rest=${raw_max_age#*m}
		secs=${rest%s}
		case "${mins}" in
		'' | 0[0-9]* | *[!0-9]*)
			printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
			exit 1
			;;
		*) ;;
		esac
		case "${secs}" in
		'' | 0[0-9]* | *[!0-9]*)
			printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
			exit 1
			;;
		*) ;;
		esac
		max_age=$((mins * 60 + secs))
		;;
	*m)
		mins=${raw_max_age%m}
		case "${mins}" in
		'' | 0[0-9]* | *[!0-9]*)
			printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
			exit 1
			;;
		*) ;;
		esac
		max_age=$((mins * 60))
		;;
	*s)
		secs=${raw_max_age%s}
		case "${secs}" in
		'' | 0[0-9]* | *[!0-9]*)
			printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
			exit 1
			;;
		*) ;;
		esac
		max_age=${secs}
		;;
	*)
		printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
		exit 1
		;;
	esac
	;;
0[0-9]*)
	printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE\n' >&2
	exit 1
	;;
*)
	max_age=${raw_max_age}
	;;
esac
if [ "${max_age}" -lt 30 ] || [ "${max_age}" -gt 600 ]; then
	printf 'healthcheck: invalid WDNS_WG_HANDSHAKE_MAX_AGE: must be within [30s, 10m]\n' >&2
	exit 1
fi

snapshot=$(sudo -n /usr/local/bin/wdns-wg-setup --status) || {
	printf 'healthcheck: wireguard status read failed\n' >&2
	exit 1
}

printf '%s' "${snapshot}" | python3 -c '
import json
import sys
import time

max_age = int(sys.argv[1])


def unhealthy(reason):
    print("healthcheck: wireguard: " + reason, file=sys.stderr)
    sys.exit(1)


try:
    doc = json.load(sys.stdin)
except ValueError:
    unhealthy("status is not JSON")
if not isinstance(doc, dict) or doc.get("interface") != "wg0":
    unhealthy("status is not a wg0 snapshot")
if doc.get("present") is not True:
    unhealthy("wg0 is absent")
handshake = doc.get("latest_handshake_epoch")
rx = doc.get("transfer_rx_bytes")
tx = doc.get("transfer_tx_bytes")
for value in (handshake, rx, tx):
    if isinstance(value, bool) or not isinstance(value, int):
        unhealthy("status fields malformed")
if handshake <= 0:
    unhealthy("no peer handshake yet")
age = int(time.time()) - handshake
if age > max_age:
    unhealthy("peer handshake stale (%ds, limit %ds)" % (age, max_age))
print("%d %d" % (rx, tx))
' "${max_age}"

#!/bin/sh
set -eu

DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${DIR}/load-config.sh"

fail() {
	printf 'healthcheck: %s\n' "$*" >&2
	exit 1
}

# parse_bool NAME DEFAULT: case-insensitive, trimmed true/false/1/0.
parse_bool() {
	name=$1
	default=$2
	raw=''
	eval "raw=\${${name}-}"
	lowered=$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')
	value=$(printf '%s' "${lowered}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
	case "${value}" in
	'') printf '%s' "${default}" ;;
	true | 1) printf 'true' ;;
	false | 0) printf 'false' ;;
	*) fail "invalid ${name}: want true, false, 1 or 0" ;;
	esac
}

# The transport comes from the same environment the controller validated at
# start: an invalid or both-enabled configuration is unhealthy (the process
# exits on it, so this is only reachable through drift).
transport=$(sh "${DIR}/transport-mode.sh")
gost_enabled=$(parse_bool GOST_ENABLED true)
hev_enabled=$(parse_bool HEV_ENABLED false)
kresd_enabled=$(parse_bool KRESD_ENABLED false)
dnsproxy_enabled=$(parse_bool DNSPROXY_ENABLED false)
if [ "${kresd_enabled}" = true ] && [ "${dnsproxy_enabled}" = true ]; then
	fail 'KRESD_ENABLED and DNSPROXY_ENABLED cannot both be true'
fi

case "${transport}" in
warp)
	# A pinned underlay gateway is checked first: it names the cause.
	if [ -n "${WARP_UNDERLAY_GATEWAY:-}" ]; then
		sh "${DIR}/underlay-gateway.sh"
	fi
	# Always verify the direct WARP data plane; verify GOST when enabled.
	sh "${DIR}/connected-to-warp.sh"
	if [ "${gost_enabled}" = true ]; then
		sh "${DIR}/through-gost.sh"
	fi
	if [ "${hev_enabled}" = true ]; then
		sh "${DIR}/through-hev.sh"
	fi
	if [ "${kresd_enabled}" = true ]; then
		python3 /usr/local/bin/knot-healthcheck.py 127.0.0.1 53 ||
			fail 'knot DNS readiness probe failed'
		sh "${DIR}/dnssec-canary.sh"
		if [ -n "${WDNS_LOCAL_PROBE_NAME:-}" ]; then
			python3 /usr/local/bin/knot-healthcheck.py 127.0.0.1 53 "${WDNS_LOCAL_PROBE_NAME}" ||
				printf 'healthcheck: warning: local DNS probe for %s failed\n' "${WDNS_LOCAL_PROBE_NAME}" >&2
		fi
	elif [ "${dnsproxy_enabled}" = true ]; then
		python3 /usr/local/bin/dnsproxy-doh-healthcheck.py ||
			fail 'dnsproxy DoH readiness probe failed'
	fi
	;;
wireguard)
	# Controller state, a fresh handshake, direct traffic (and proxied traffic
	# when enabled), moving tunnel byte counters, and the configured resolver.
	sh "${DIR}/transport-state.sh" wireguard wgonly ready
	wg_stats_dir=${WDNS_WG_SYSFS_STATS:-/sys/class/net/wg0/statistics}
	if [ -r "${wg_stats_dir}/rx_bytes" ] && [ -r "${wg_stats_dir}/tx_bytes" ]; then
		read -r before_rx <"${wg_stats_dir}/rx_bytes"
		read -r before_tx <"${wg_stats_dir}/tx_bytes"
		sh "${DIR}/wireguard-direct.sh"
		if [ "${gost_enabled}" = true ]; then
			sh "${DIR}/wireguard-through-gost.sh"
		fi
		if [ "${hev_enabled}" = true ]; then
			sh "${DIR}/wireguard-through-hev.sh"
		fi
		read -r after_rx <"${wg_stats_dir}/rx_bytes"
		read -r after_tx <"${wg_stats_dir}/tx_bytes"
		sh "${DIR}/wireguard-status.sh" >/dev/null
	else
		before=$(sh "${DIR}/wireguard-status.sh")
		sh "${DIR}/wireguard-direct.sh"
		if [ "${gost_enabled}" = true ]; then
			sh "${DIR}/wireguard-through-gost.sh"
		fi
		if [ "${hev_enabled}" = true ]; then
			sh "${DIR}/wireguard-through-hev.sh"
		fi
		after=$(sh "${DIR}/wireguard-status.sh")
		read -r before_rx before_tx <<EOF
${before}
EOF
		read -r after_rx after_tx <<EOF
${after}
EOF
	fi
	[ "${after_rx}" -gt "${before_rx}" ] || fail 'wireguard: no bytes were received through wg0 during the probes'
	[ "${after_tx}" -gt "${before_tx}" ] || fail 'wireguard: no bytes were sent through wg0 during the probes'
	if [ "${kresd_enabled}" = true ]; then
		python3 /usr/local/bin/knot-healthcheck.py 127.0.0.1 53 ||
			fail 'knot DNS readiness probe failed'
		sh "${DIR}/dnssec-canary.sh"
	elif [ "${dnsproxy_enabled}" = true ]; then
		python3 /usr/local/bin/dnsproxy-doh-healthcheck.py ||
			fail 'dnsproxy DoH readiness probe failed'
	fi
	;;
none)
	# Safe-disabled is a deliberate, static, healthy state: egress is denied
	# by policy and no child is running, so there is no data plane to probe.
	sh "${DIR}/transport-state.sh" none deny-all safe-disabled
	;;
*)
	fail "unknown transport: ${transport}"
	;;
esac

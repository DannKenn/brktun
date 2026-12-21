#!/bin/sh
# Family selection shared by all shell HTTP probes. IPv4-only/IPv6-only mode
# constrains curl's local connection; SOCKS5H target names are still resolved
# by GOST.
curl_probe() {
	if [ -n "${WARP_IPV4_DISABLE:-}" ] && [ -n "${WARP_IPV6_DISABLE:-}" ]; then
		printf 'healthcheck: WARP_IPV4_DISABLE and WARP_IPV6_DISABLE cannot both be set\n' >&2
		return 64
	fi
	if [ -n "${WARP_IPV6_DISABLE:-}" ]; then
		curl -4 "$@"
	elif [ -n "${WARP_IPV4_DISABLE:-}" ]; then
		curl -6 "$@"
	else
		curl "$@"
	fi
}

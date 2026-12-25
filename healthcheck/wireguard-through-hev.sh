#!/bin/sh
# Proxied data-plane probe for WireGuard transport: the same URL through the
# local Hev listener, so a listening-but-not-forwarding Hev is unhealthy.
set -eu

DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${DIR}/curl-family.sh"

proxy_url=${HEV_PROXY_URL:-socks5h://127.0.0.1:1081}
probe_url=${WIREGUARD_PROBE_URL:-${WARP_TRACE_URL:-https://cloudflare.com/cdn-cgi/trace}}

set +e
hev_curl_probe --fail --silent --show-error --max-time 5 --connect-timeout 3 \
	--output /dev/null --noproxy '' --proxy "${proxy_url}" "${probe_url}"
probe_rc=$?
set -e
if [ "${probe_rc}" -eq 64 ]; then
	exit 1
fi
if [ "${probe_rc}" -ne 0 ]; then
	printf 'healthcheck: Hev proxied WireGuard probe failed (%s)\n' "${probe_url}" >&2
	exit 1
fi

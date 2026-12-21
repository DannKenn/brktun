#!/bin/sh
set -eu

DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${DIR}/curl-family.sh"

proxy_url=${GOST_PROXY_URL:-socks5h://127.0.0.1:1080}
trace_url=${WARP_TRACE_URL:-https://cloudflare.com/cdn-cgi/trace}

# This is intentionally a proxied request, not a listener/process check. The
# response must prove that GOST reaches the WARP data plane.
set +e
trace=$(curl_probe --fail --silent --show-error --max-time 5 --connect-timeout 3 \
	--noproxy '' --proxy "${proxy_url}" "${trace_url}")
probe_rc=$?
set -e
if [ "${probe_rc}" -eq 64 ]; then
	exit 1
fi
if [ "${probe_rc}" -ne 0 ]; then
	printf 'healthcheck: GOST proxied WARP trace request failed (%s)\n' "${trace_url}" >&2
	exit 1
fi
if ! printf '%s\n' "${trace}" | grep -Eq '^warp=(on|plus)$'; then
	printf 'healthcheck: GOST proxied WARP trace did not report warp=on or warp=plus (%s)\n' "${trace_url}" >&2
	exit 1
fi

if [ -n "${WDNS_LOCAL_PROBE_URL:-}" ]; then
	set +e
	curl_probe --fail --silent --show-error --max-time 5 --connect-timeout 3 \
		--noproxy '' --proxy "${proxy_url}" "${WDNS_LOCAL_PROBE_URL}" >/dev/null
	probe_rc=$?
	set -e
	[ "${probe_rc}" -eq 0 ] ||
		printf 'healthcheck: warning: local GOST probe for %s failed\n' "${WDNS_LOCAL_PROBE_URL}" >&2
fi

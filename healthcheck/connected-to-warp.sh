#!/bin/sh
set -eu

DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${DIR}/curl-family.sh"

trace_url=${WARP_TRACE_URL:-https://cloudflare.com/cdn-cgi/trace}

# A successful process/control check is insufficient: the trace must report a
# WARP data-plane result.
set +e
trace=$(curl_probe --fail --silent --show-error --max-time 5 --connect-timeout 3 "${trace_url}")
probe_rc=$?
set -e
if [ "${probe_rc}" -eq 64 ]; then
	exit 1
fi
if [ "${probe_rc}" -ne 0 ]; then
	printf 'healthcheck: direct WARP trace request failed (%s)\n' "${trace_url}" >&2
	exit 1
fi
if ! printf '%s\n' "${trace}" | grep -Eq '^warp=(on|plus)$'; then
	printf 'healthcheck: direct WARP trace did not report warp=on or warp=plus (%s)\n' "${trace_url}" >&2
	exit 1
fi

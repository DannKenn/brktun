#!/bin/sh
# Opt-in DNSSEC canary gate. With WDNS_DNSSEC_CANARY_READINESS=enforce the
# health check fails while the controller's validation canary is latched
# unhealthy (a validator that stopped validating, or that stopped rejecting
# the deliberately broken zone). The default (empty or "report") never
# gates: the canary state is then informational on /status only.
#
# The state is read from the controller's /status JSON (field
# dnssec_canary.state). The HTTP status is ignored on purpose: /status is
# 503 whenever readiness is down, and readiness itself runs this script, so
# honouring it would deadlock a recovery. In enforce mode an explicit
# "unhealthy" fails, and so does a /status that cannot be read or is not JSON
# (the controller serving it is gone, so the canary cannot be vouched for);
# "unknown", "failing" (below the alarm threshold), "healthy" and an absent
# field pass.
set -eu

fail() {
	printf 'healthcheck: %s\n' "$*" >&2
	exit 1
}

lowered=$(printf '%s' "${WDNS_DNSSEC_CANARY_READINESS:-}" | tr '[:upper:]' '[:lower:]')
mode=$(printf '%s' "${lowered}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
case "${mode}" in
'' | report) exit 0 ;;
enforce) ;;
*) fail 'invalid WDNS_DNSSEC_CANARY_READINESS: want report or enforce' ;;
esac

url=${WDNS_READINESS_STATUS_URL:-http://127.0.0.1:8081/status}
body=$(curl -sS --noproxy '*' --max-time 3 "${url}") || fail "dnssec canary: cannot read ${url}"
printf '%s' "${body}" | python3 -c '
import json
import sys

try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit("healthcheck: dnssec canary: status is not JSON")
canary = doc.get("dnssec_canary") if isinstance(doc, dict) else None
state = canary.get("state") if isinstance(canary, dict) else None
if state == "unhealthy":
    sys.exit("healthcheck: dnssec canary latched unhealthy: " + str(canary.get("detail", "")))
'

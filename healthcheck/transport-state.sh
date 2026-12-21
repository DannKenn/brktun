#!/bin/sh
# Validates the controller's transport state file against the environment.
#
#   transport-state.sh <transport> <policy> [<phase>]
#
# The file (written atomically by brktun) is
#   {"transport":..,"phase":..,"policy":..,"detail":..,"updated_unix":N}
# Unhealthy (exit 1, reason on stderr): file missing/unreadable/malformed,
# transport or policy different from what the environment selects (a
# mismatch means the container is not running the configuration it was
# started with), phase different from the expected one, or, except for the
# static safe-disabled phase, a state not refreshed within the freshness
# window (the controller republishes it at least every recovery tick, so a
# stale file means a wedged or dead controller).
set -eu

expected_transport=${1:?usage: transport-state.sh <transport> <policy> [<phase>]}
expected_policy=${2:?usage: transport-state.sh <transport> <policy> [<phase>]}
expected_phase=${3-}
state_file=${WDNS_TRANSPORT_STATE_FILE:-/run/wdns/transport-state.json}
max_age=${WDNS_TRANSPORT_STATE_MAX_AGE:-60}

case "${max_age}" in
'' | *[!0-9]*)
	printf 'healthcheck: invalid WDNS_TRANSPORT_STATE_MAX_AGE\n' >&2
	exit 1
	;;
*) ;;
esac

exec python3 - "${state_file}" "${expected_transport}" "${expected_policy}" "${expected_phase}" "${max_age}" <<'PY'
import json
import sys
import time

path, want_transport, want_policy, want_phase, max_age = sys.argv[1:6]


def unhealthy(reason: str) -> None:
    print("healthcheck: transport state: " + reason, file=sys.stderr)
    sys.exit(1)


try:
    with open(path, encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError) as exc:
    unhealthy("unreadable (%s)" % type(exc).__name__)
if not isinstance(state, dict):
    unhealthy("not a JSON object")

transport = state.get("transport")
phase = state.get("phase")
policy = state.get("policy")
updated = state.get("updated_unix")
if transport != want_transport:
    unhealthy("transport %r does not match configured %r" % (transport, want_transport))
if policy != want_policy:
    unhealthy("policy %r does not match expected %r" % (policy, want_policy))
if want_phase and phase != want_phase:
    unhealthy("phase %r, want %r" % (phase, want_phase))
if phase == "safe-disabled":
    # Static by design: nothing refreshes it, so age is not evidence.
    sys.exit(0)
if isinstance(updated, bool) or not isinstance(updated, int):
    unhealthy("updated_unix missing")
age = int(time.time()) - updated
limit = int(max_age)
if age > limit:
    unhealthy("stale (%ds old, limit %ds)" % (age, limit))
if age < -limit:
    unhealthy("stale: future timestamp (%ds ahead, limit %ds)" % (-age, limit))
PY

#!/bin/sh
# Resolves the active transport from the container environment with the same
# defaults and validation as internal/config (WARP_ENABLED=true,
# WIREGUARD_ENABLED=false, WIREGUARD_CONFIG pinned). Prints exactly one of
# warp|wireguard|none on stdout; every configuration the controller would
# reject exits 1 with the reason on stderr (the process never starts there,
# so health must not report it healthy either).
set -eu

DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
. "${DIR}/load-config.sh"

fail() {
	printf 'healthcheck: %s\n' "$*" >&2
	exit 1
}

# parse_bool NAME DEFAULT: case-insensitive, trimmed true/false/1/0.
# An unset or blank variable takes the default.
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

warp=$(parse_bool WARP_ENABLED true)
wireguard=$(parse_bool WIREGUARD_ENABLED false)

if [ "${warp}" = true ] && [ "${wireguard}" = true ]; then
	fail 'WARP_ENABLED and WIREGUARD_ENABLED cannot both be true'
fi

if [ "${warp}" = true ]; then
	printf 'warp\n'
	exit 0
fi

# Legacy WARP-bootstrap WireGuard is valid only while WARP is the transport.
case "${WG_BOOTSTRAP_CONF-}" in
*[![:space:]]*)
	fail 'WG_BOOTSTRAP_CONF applies only when WARP is the transport'
	;;
*)
	: # Empty and whitespace-only values are allowed.
	;;
esac

if [ "${wireguard}" = true ]; then
	# Only the exact cleaned default path is accepted (it is pinned in sudoers).
	conf=$(printf '%s' "${WIREGUARD_CONFIG:-/etc/wireguard/wg0.conf}" | sed 's#/\{2,\}#/#g; s#/\./#/#g; s#/\.$##; s#\(.\)/$#\1#')
	[ "${conf}" = /etc/wireguard/wg0.conf ] || fail 'WIREGUARD_CONFIG must be /etc/wireguard/wg0.conf'
	printf 'wireguard\n'
	exit 0
fi

printf 'none\n'

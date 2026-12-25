#!/bin/sh
# Loads healthcheck-relevant settings from config.yaml (WDNS_CONFIG or
# /etc/wdns/config.yaml) into the shell environment without overriding any
# variable that is already set in the environment. No external YAML library
# is required; uses stdlib python3.

if [ "${WDNS_CONFIG_LOADED:-0}" != 1 ]; then
	WDNS_CONFIG_LOADED=1
	export WDNS_CONFIG_LOADED

	_wdns_cfg=${WDNS_CONFIG:-/etc/wdns/config.yaml}
	if [ -n "${WDNS_CONFIG:-}" ] && [ ! -r "${_wdns_cfg}" ]; then
		printf 'healthcheck: config file not readable: %s\n' "${_wdns_cfg}" >&2
		exit 1
	fi

	if [ -x /usr/local/bin/brktun ]; then
		_wdns_health=$(/usr/local/bin/brktun config healthcheck) || {
			printf 'healthcheck: cannot resolve runtime configuration\n' >&2
			exit 1
		}
		# The controller has already applied environment overrides. Accept only
		# the fixed activation keys and normalized booleans, never shell code.
		while IFS= read -r _wdns_line; do
			case "${_wdns_line}" in
			WARP_ENABLED=* | WIREGUARD_ENABLED=* | GOST_ENABLED=* | HEV_ENABLED=* | KRESD_ENABLED=* | DNSPROXY_ENABLED=*)
				case "${_wdns_line#*=}" in
				true | false) export "${_wdns_line%%=*}=${_wdns_line#*=}" ;;
				*)
					printf 'healthcheck: invalid activation value\n' >&2
					exit 1
					;;
				esac
				;;
			*)
				printf 'healthcheck: unexpected activation key\n' >&2
				exit 1
				;;
			esac
		done <<EOF_HEALTH
${_wdns_health}
EOF_HEALTH
		: "${WARP_ENABLED:?missing WARP_ENABLED in healthcheck configuration}"
		unset _wdns_health _wdns_line
	fi
	if [ -r "${_wdns_cfg}" ]; then
		_wdns_exports=$(
			python3 - "${_wdns_cfg}" <<'PYEOF'
import os
import shlex
import sys

path = sys.argv[1]
mapping = {
    ("warp", "enabled"): ("WARP_ENABLED", "bool"),
    ("warp", "ipv6_disable"): ("WARP_IPV6_DISABLE", "bool_flag"),
    ("warp", "ipv4_disable"): ("WARP_IPV4_DISABLE", "bool_flag"),
    ("warp", "underlay_gateway"): ("WARP_UNDERLAY_GATEWAY", "scalar"),
    ("wireguard", "enabled"): ("WIREGUARD_ENABLED", "bool"),
    ("wireguard", "config"): ("WIREGUARD_CONFIG", "scalar"),
    ("wireguard", "probe_url"): ("WIREGUARD_PROBE_URL", "scalar"),
    ("wireguard", "handshake_max_age"): ("WDNS_WG_HANDSHAKE_MAX_AGE", "scalar"),
    ("kresd", "enabled"): ("KRESD_ENABLED", "bool"),
    ("dnsproxy", "enabled"): ("DNSPROXY_ENABLED", "bool"),
    ("gost", "enabled"): ("GOST_ENABLED", "bool"),
    ("gost", "proxy_url"): ("GOST_PROXY_URL", "scalar"),
    ("hev", "enabled"): ("HEV_ENABLED", "bool"),
    ("hev", "username"): ("HEV_USERNAME", "scalar"),
    ("hev", "password"): ("HEV_PASSWORD", "scalar"),
    ("dnssec", "canary_readiness"): ("WDNS_DNSSEC_CANARY_READINESS", "scalar"),
    ("local_network", "probe_name"): ("WDNS_LOCAL_PROBE_NAME", "scalar"),
    ("local_network", "probe_url"): ("WDNS_LOCAL_PROBE_URL", "scalar"),
}


def strip_comment(raw):
    raw = raw.strip()
    quote = None
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if quote == '"' and ch == "\\":
            escaped = True
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            continue
        if ch == "#" and (idx == 0 or raw[idx - 1] in (" ", "\t")):
            return raw[:idx].strip()
    return raw


def parse_scalar(raw):
    val = strip_comment(raw)
    if val in ("", "null", "~"):
        return ""
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


section = None
values = {}
with open(path, "r", encoding="utf-8-sig") as fh:
    for raw_line in fh:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        content = raw_line[indent:].rstrip("\r\n")
        if indent == 0:
            if ":" in content:
                section = content.split(":", 1)[0].strip()
            continue
        if section is None or content.startswith("- ") or content == "-":
            continue
        if ":" not in content:
            continue
        key, rest = content.split(":", 1)
        key = key.strip()
        spec = mapping.get((section, key))
        if spec is None:
            continue
        env_key, kind = spec
        val = parse_scalar(rest)
        if kind == "bool_flag":
            low = val.lower()
            if low in ("true", "1"):
                val = "1"
            elif low in ("false", "0", ""):
                val = ""
        values[env_key] = val

# As internal/config: a blank variable is unset, except the address-family
# flags, where set but empty overrides config.yaml.
family_flags = ("WARP_IPV4_DISABLE", "WARP_IPV6_DISABLE")
for env_key, val in values.items():
    current = os.environ.get(env_key)
    if current is None or (not current.strip() and env_key not in family_flags):
        print(f"{env_key}={shlex.quote(val)}")
        print(f"export {env_key}")
PYEOF
		) || exit 1
		if [ -n "${_wdns_exports}" ]; then
			eval "${_wdns_exports}"
		fi
	fi
	_wdns_warp_enabled=$(awk -v raw="${WARP_ENABLED-}" 'BEGIN {
		raw = tolower(raw)
		gsub(/^[[:space:]]+|[[:space:]]+$/, "", raw)
		print raw
	}')
	case "${_wdns_warp_enabled}" in
	false | 0)
		WARP_IPV4_DISABLE=''
		WARP_IPV6_DISABLE=''
		export WARP_IPV4_DISABLE WARP_IPV6_DISABLE
		;;
	*) ;;
	esac
	unset _wdns_cfg _wdns_exports _wdns_warp_enabled
fi

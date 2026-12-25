#!/bin/sh
# Family selection shared by all shell HTTP probes. IPv4-only/IPv6-only mode
# constrains direct probes. A proxied probe is left alone: curl's family flag
# would only constrain the hop to the local listener, and `curl -6` cannot
# reach the default 127.0.0.1 proxy address. The proxy owns egress.
curl_probe() {
	# Same booleans as internal/config: true/false/1/0, blank is false.
	_family=$(
		awk -v v4="${WARP_IPV4_DISABLE-}" -v v6="${WARP_IPV6_DISABLE-}" '
			function flag(name, raw) {
				raw = tolower(raw)
				gsub(/^[[:space:]]+|[[:space:]]+$/, "", raw)
				if (raw == "true" || raw == "1") return 1
				if (raw != "" && raw != "false" && raw != "0") {
					printf "healthcheck: invalid %s: want true, false, 1 or 0\n", name > "/dev/stderr"
					bad = 1
				}
				return 0
			}
			BEGIN {
				no4 = flag("WARP_IPV4_DISABLE", v4)
				no6 = flag("WARP_IPV6_DISABLE", v6)
				if (no4 && no6) {
					print "healthcheck: WARP_IPV4_DISABLE and WARP_IPV6_DISABLE cannot both be set" > "/dev/stderr"
					bad = 1
				}
				if (bad) exit 1
				if (no6) print "-4"
				else if (no4) print "-6"
			}'
	) || return 64
	case " $* " in
	*" --proxy "*) curl "$@" ;;
	*) curl ${_family:+"${_family}"} "$@" ;;
	esac
}

# Proxied probe through Hev. With HEV_USERNAME/HEV_PASSWORD set, curl reads the
# proxy credentials from stdin, so they never appear in argv or output.
hev_curl_probe() {
	if [ -z "${HEV_USERNAME:-}${HEV_PASSWORD:-}" ]; then
		curl_probe "$@"
	else
		_hev_config=$(
			sed 's/[\\"]/\\&/g; s/.*/proxy-user = "&"/' <<CREDENTIALS
${HEV_USERNAME:-}:${HEV_PASSWORD:-}
CREDENTIALS
		)
		curl_probe --config - "$@" <<CONFIG
${_hev_config}
CONFIG
	fi
}

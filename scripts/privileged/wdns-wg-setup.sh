#!/bin/sh
# Ephemeral DNS-crutch setup for wg0 from the mounted wg-quick
# configuration: interface MTU/address, peer host route via the underlay,
# DNS-ONLY resolver routes via the tunnel, a 127.0.0.2/127.0.0.3 shim to the
# elected resolver, handshake verification, and atomic teardown.
#
# Design (proven live, B1/B2): wg0 carries bootstrap DNS ONLY. Warp data
# stays direct; the tunnel never sees MASQUE volume, so VPN policers stay
# quiet. After warp connects, --teardown removes routes AND shim together
# (no orphan shim can fall back to WAN DNS), and the interface is deleted
# by the caller. This helper NEVER installs a default route via wg0, and
# deletes a stale one if present.
set -eu

conf=/run/wg/wg0.conf
resolvers_file=/run/wg/dns-resolvers
shim_table=wdns_wg_shim

fail() {
	printf '%s\n' "wdns-wg-setup: $*" >&2
	exit 1
}

# NOTE: no top-level readability check here by design: --teardown and
# --verify must work with the conf file GONE (mid-run deletion fails
# closed, never half-configured). Modes that parse the file check it
# themselves.

read_config() {
	# Read only the first IPv4 address and first peer Endpoint from their
	# respective wg-quick sections; ignore blank lines and full-line comments.
	config_values=$(awk '
        /^[[:space:]]*\[/ {
            section = $0
            gsub(/[[:space:]]/, "", section)
            next
        }
        /^[[:space:]]*#/ || /^[[:space:]]*;/ || /^[[:space:]]*$/ { next }
        {
            line = $0
            sub(/[[:space:]]*[#;].*$/, "", line)
            split(line, kv, "=")
            key = kv[1]
            value = substr(line, index(line, "=") + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
            if (section == "[Interface]" && key == "Address" && address == "") {
                address_count = split(value, addresses, ",")
                for (i = 1; i <= address_count; i++) {
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", addresses[i])
                    if (addresses[i] ~ /^[0-9][0-9.]*\/[0-9]+$/) {
                        address = addresses[i]
                        break
                    }
                }
            }
            if (section == "[Peer]" && key == "Endpoint" && endpoint == "")
                endpoint = value
            # MTU is wg-quick spelling for the interface MTU; wg setconf
            # rejects it, so it is consumed here for `ip link set mtu`.
            # Absent MTU falls back to the shell default below (1280).
            if (section == "[Interface]" && key == "MTU" && wgmtu == "")
                wgmtu = value
        }
        END { print address "\t" endpoint "\t" wgmtu }
    ' "${conf}")
	addr=$(printf '%s\n' "${config_values}" | awk -F '\t' '{ print $1 }')
	endpoint=$(printf '%s\n' "${config_values}" | awk -F '\t' '{ print $2 }')
	mtu=$(printf '%s\n' "${config_values}" | awk -F '\t' '{ print $3 }')
	[ -n "${addr}" ] || fail "no IPv4 Address found in [Interface] of ${conf}"
	[ -n "${endpoint}" ] || fail "no Endpoint found in [Peer] of ${conf}"
	# Default 1280: the kernel default (1420) blackholes on real Internet
	# paths (observed live: handshake completes, data stalls one-way).
	# Explicit MTU in the validated range wins; anything else fails closed.
	if [ -z "${mtu}" ]; then
		mtu="1280"
	fi
	case "${mtu}" in
	'' | *[!0-9]*) fail "invalid Interface MTU: ${mtu}" ;;
	*) ;;
	esac
	if [ "${mtu}" -lt 1280 ] || [ "${mtu}" -gt 9000 ]; then
		fail "Interface MTU ${mtu} outside [1280, 9000]"
	fi

	case "${endpoint}" in
	\[*\]:*)
		fail "IPv6 endpoints are not supported by this IPv4 route setup"
		;;
	*:*)
		peer_host=${endpoint%:*}
		peer_port=${endpoint##*:}
		;;
	*)
		fail "invalid peer Endpoint: ${endpoint}"
		;;
	esac
	case "${peer_port}" in
	'' | *[!0-9]*) fail "invalid peer port: ${peer_port}" ;;
	*) ;;
	esac
	case "${peer_host}" in
	'' | */* | *:*) fail "invalid peer host: ${peer_host}" ;;
	*) ;;
	esac

	case "${peer_host}" in
	*[!0-9.]*)
		resolved=$(/usr/bin/getent ahostsv4 "${peer_host}" 2>/dev/null || true)
		peer_ip=$(printf '%s\n' "${resolved}" | awk 'NR == 1 { print $1; exit }')
		;;
	*) peer_ip=${peer_host} ;;
	esac
	[ -n "${peer_ip}" ] || fail "could not resolve peer endpoint host: ${peer_host}"
}

valid_resolver() {
	# Bare IPv4 only (no CIDR, no names): shim DNAT targets need literals.
	case "$1" in
	'' | */* | *:*) return 1 ;;
	*) ;;
	esac
	case "$1" in
	*[!0-9.]*) return 1 ;;
	*) ;;
	esac
	return 0
}

dns_probe() {
	# One DNS query for example.com A through the tunnel; exit 0 on any
	# answer within 2s. Single packet per resolver: gentle by design, so
	# VPN policers never notice the election.
	/usr/bin/python3 -c '
import socket, struct, sys, random
ip = sys.argv[1]
q = struct.pack(">HHHHHH", random.getrandbits(16), 0x0100, 1, 0, 0, 0)
q += b"\x07example\x03com\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
try:
    s.sendto(q, (ip, 53))
    s.recvfrom(512)
except Exception:
    sys.exit(1)
' "$1" 2>/dev/null
}

install_shim() {
	# Atomic single transaction: table create-if-missing, flush, chain,
	# both warp self-DNS addresses to the elected resolver. A failed load
	# keeps the old table, so no half-installed shim can leak.
	command -v nft >/dev/null 2>&1 || fail "nftables unavailable for DNS shim"
	nft -f - <<EOF || fail "could not install DNS shim"
add table inet ${shim_table}
flush table inet ${shim_table}
add chain inet ${shim_table} out { type nat hook output priority dstnat; policy accept; }
add rule inet ${shim_table} out udp dport 53 ip daddr 127.0.0.2 dnat to $1
add rule inet ${shim_table} out tcp dport 53 ip daddr 127.0.0.2 dnat to $1
add rule inet ${shim_table} out udp dport 53 ip daddr 127.0.0.3 dnat to $1
add rule inet ${shim_table} out tcp dport 53 ip daddr 127.0.0.3 dnat to $1
EOF
}

remove_shim() {
	# Idempotent: absent table is the desired end state, not an error.
	nft delete table inet "${shim_table}" 2>/dev/null || true
}

# warp-svc installs its own policy-routing rule (priority 32765: unmarked
# packets -> its tunnel table) whose covering supernets SHADOW main-table
# /32s the moment its tunnels start establishing (observed live: 1.1.1.1
# resolving dev CloudflareWARP despite a main-table /32 via wg0). A pin
# rule at priority 1000 forces these destinations to the main table no
# matter what warp installs or deletes around it. Teardown must remove
# every pin (a surviving pin would force post-wg0 DNS to main -> direct
# WAN = leak).
pin_main_table() {
	# Priority 500 beats every observed warp rule (999, 32765) while
	# losing only to the local table (0), which must stay first.
	# Idempotent: a failed bring-up deletes wg0 without running
	# --teardown, so pins from that attempt are still installed when the
	# next relift calls us again; a bare `rule add` then fails EEXIST
	# under set -e and every later relift dies the same way.
	unpin_main_table "$1"
	/usr/sbin/ip -4 rule add to "$1/32" lookup main pref 500
}

unpin_main_table() {
	/usr/sbin/ip -4 rule del to "$1/32" lookup main pref 500 2>/dev/null || true
}

# Transport mode (WIREGUARD_ENABLED=true): wg0 is the permanent, ONLY
# egress. The helper re-validates the mounted conf on its own (it runs as
# root; the controller's Go parser runs unprivileged and is not trusted
# by this side), executes NOTHING from it (no PreUp/PostUp/PreDown/PostDown
# - such directives are rejected, never run), never echoes a value from it,
# and only ever invokes pinned absolute binaries through an argv list.
#   up:       MTU, interface addresses, endpoint host route via the
#             underlay (so marked WireGuard packets never loop into wg0),
#             AllowedIPs routes via wg0. 0.0.0.0/0 and ::/0 become two /1
#             halves each: the underlay default route stays untouched
#             (idempotent re-runs, endpoint lookup stays stable) and
#             deleting wg0 removes every tunnel route with it. Idempotent:
#             stale addresses/routes of an earlier conf are removed AFTER
#             the new ones exist (no route-less window).
#   teardown: removes the endpoint host route; wg0 itself is deleted by
#             the caller. The nft policy is never touched here: with wg0
#             gone, payload meets the egress-wgonly drops.
transport() {
	/usr/bin/python3 - "$1" <<'PYEOF'
import ipaddress
import json
import os
import subprocess
import sys

DEFAULT_CONF = "/etc/wireguard/wg0.conf"
STAGED_CONF = "/run/wg/wg0-transport.conf"
CONF = STAGED_CONF if os.path.isfile(STAGED_CONF) else DEFAULT_CONF
STATE = "/run/wg/transport-endpoint-route"
IP = "/usr/sbin/ip"
WG = "wg0"
UNSUPPORTED = ("preup", "postup", "predown", "postdown", "saveconfig", "table", "fwmark")
IFACE_KEYS = ("privatekey", "address", "listenport", "mtu", "dns")
PEER_KEYS = ("publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive")


def die(message):
    sys.stderr.write("wdns-wg-setup: %s\n" % message)
    sys.exit(1)


def run(*argv, check=True):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        die("%s could not run: %s" % (argv[0], exc.__class__.__name__))
    if check and result.returncode != 0:
        die("%s %s failed: %s" % (argv[0], " ".join(argv[1:3]), result.stderr.strip()))
    return result


def ipj(*args):
    result = run(IP, "-j", *args)
    try:
        return json.loads(result.stdout or "[]")
    except ValueError:
        die("ip returned malformed json")


def parse_endpoint(value, number):
    if value.startswith("["):
        host, sep, port = value[1:].partition("]:")
    else:
        host, sep, port = value.rpartition(":")
    if not sep or "%" in host or not port.isdigit() or not 1 <= int(port) <= 65535:
        die("line %d: Endpoint must be IP:port with an IP literal" % number)
    try:
        peer = ipaddress.ip_address(host)
    except ValueError:
        die("line %d: Endpoint must be IP:port with an IP literal" % number)
    if peer.is_unspecified or peer.is_loopback or peer.is_multicast:
        die("line %d: Endpoint address is not a routable unicast address" % number)
    return peer


def parse_conf():
    try:
        with open(CONF, "r", encoding="utf-8") as handle:
            text = handle.read(65537)
    except OSError as exc:
        die("cannot read %s: %s" % (CONF, exc.strerror))
    if len(text) > 65536:
        die("%s exceeds 64 KiB" % CONF)
    conf = {"addresses": [], "allowed": [], "endpoint": None, "mtu": 1280}
    section = None
    counts = {"interface": 0, "peer": 0}
    seen = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            name = line[1:-1].strip().lower() if line.endswith("]") else ""
            if name not in counts:
                die("line %d: unknown or malformed section header" % number)
            counts[name] += 1
            if counts["peer"] > 1:
                die("multiple [Peer] sections are not supported")
            if counts["interface"] > 1:
                die("multiple [Interface] sections are not supported")
            section, seen = name, set()
            continue
        if section is None:
            die("line %d: directive outside a section" % number)
        key, sep, value = line.partition("=")
        if not sep:
            die("line %d: not a key = value pair" % number)
        key, value = key.strip().lower(), value.strip()
        if key in UNSUPPORTED:
            die("line %d: directive %s is not supported and is never executed" % (number, key))
        if key not in (IFACE_KEYS if section == "interface" else PEER_KEYS):
            die("line %d: unknown directive for [%s]" % (number, section))
        if key not in ("address", "allowedips") and key in seen:
            die("line %d: duplicate directive" % number)
        seen.add(key)
        if key == "address":
            for part in value.split(","):
                try:
                    conf["addresses"].append(ipaddress.ip_interface(part.strip()))
                except ValueError:
                    die("line %d: invalid Address" % number)
        elif key == "mtu":
            if not value.isdigit() or not 1280 <= int(value) <= 9000:
                die("line %d: MTU outside [1280, 9000]" % number)
            conf["mtu"] = int(value)
        elif key == "allowedips":
            for part in value.split(","):
                if part.strip():
                    try:
                        conf["allowed"].append(ipaddress.ip_network(part.strip(), strict=False))
                    except ValueError:
                        die("line %d: invalid AllowedIPs entry" % number)
        elif key == "endpoint":
            conf["endpoint"] = parse_endpoint(value, number)
    if counts["interface"] != 1 or counts["peer"] != 1:
        die("exactly one [Interface] and one [Peer] section are required")
    if not conf["addresses"] or not conf["allowed"] or conf["endpoint"] is None:
        die("Address, AllowedIPs and Endpoint are required")
    return conf


def sync_addresses(wanted):
    wanted_set = {str(item) for item in wanted}
    for item in wanted:
        run(IP, "addr", "replace", str(item), "dev", WG)
    for iface in ipj("addr", "show", "dev", WG):
        for info in iface.get("addr_info", []):
            if info.get("scope") == "link" or not info.get("local"):
                continue
            current = str(ipaddress.ip_interface("%s/%s" % (info["local"], info["prefixlen"])))
            if current not in wanted_set:
                run(IP, "addr", "del", current, "dev", WG)


def route_covering(peer):
    # Longest-prefix main-table route covering the endpoint, never via wg0
    # and never our own previous host route (recomputed fresh every run,
    # the same selection the controller's Go side uses for UNDERLAY_DEV).
    family = "-6" if peer.version == 6 else "-4"
    zero = ipaddress.ip_network("0.0.0.0/0" if peer.version == 4 else "::/0")
    best = None
    for route in ipj(family, "route", "show", "table", "main"):
        dev, dst = route.get("dev"), route.get("dst")
        if dev in (None, WG) or dst is None or route.get("type", "unicast") != "unicast":
            continue
        try:
            network = zero if dst == "default" else ipaddress.ip_network(dst, strict=False)
        except ValueError:
            continue
        if network.version != peer.version or peer not in network:
            continue
        if network.prefixlen == peer.max_prefixlen and route.get("protocol") == "static":
            continue
        rank = (network.prefixlen, -int(route.get("metric", 0)))
        if best is None or rank > best[0]:
            best = (rank, route)
    if best is None:
        die("no underlay route to the peer endpoint (fail-closed)")
    return family, best[1]


def halves(network):
    if network.prefixlen == 0:
        return list(network.subnets(prefixlen_diff=1))
    return [network]


def sync_routes(allowed):
    wanted = set()
    for network in allowed:
        for part in halves(network):
            wanted.add(part)
            family = "-6" if part.version == 6 else "-4"
            run(IP, family, "route", "replace", str(part), "dev", WG, "proto", "static")
    for family in ("-4", "-6"):
        for route in ipj(family, "route", "show", "dev", WG, "proto", "static"):
            dst = route.get("dst")
            try:
                network = ipaddress.ip_network(dst, strict=False)
            except (TypeError, ValueError):
                continue
            if network not in wanted:
                run(IP, family, "route", "del", str(network), "dev", WG, "proto", "static", check=False)


def read_state():
    try:
        with open(STATE, "r", encoding="utf-8") as handle:
            return ipaddress.ip_address(handle.read(64).strip())
    except (OSError, ValueError):
        return None


def endpoint_route_del(peer):
    family = "-6" if peer.version == 6 else "-4"
    run(IP, family, "route", "del", "%s/%d" % (peer, peer.max_prefixlen), "proto", "static", check=False)


def up():
    conf = parse_conf()
    run(IP, "link", "set", WG, "mtu", str(conf["mtu"]))
    sync_addresses(conf["addresses"])
    run(IP, "link", "set", WG, "up")
    peer = conf["endpoint"]
    old = read_state()
    family, route = route_covering(peer)
    args = [family, "route", "replace", "%s/%d" % (peer, peer.max_prefixlen)]
    if route.get("gateway"):
        args += ["via", route["gateway"]]
    run(IP, *args, "dev", route["dev"], "proto", "static")
    with open(STATE, "w", encoding="utf-8") as handle:
        handle.write("%s\n" % peer)
    if old is not None and old != peer:
        endpoint_route_del(old)
    sync_routes(conf["allowed"])


def teardown():
    peer = read_state()
    if peer is not None:
        endpoint_route_del(peer)
    try:
        os.remove(STATE)
    except OSError:
        pass


if sys.argv[1] == "up":
    up()
elif sys.argv[1] == "teardown":
    teardown()
else:
    die("unknown transport action")
PYEOF
}

case "${1-}" in
--dns-only)
	shift
	[ -r "${conf}" ] || fail "cannot read ${conf}"
	read_config
	/usr/sbin/ip link set wg0 mtu "${mtu}"
	default_routes=$(/usr/sbin/ip -4 route show default || true)
	default_route_info=$(printf '%s\n' "${default_routes}" | awk '
		/^default[[:space:]]/ {
			gw = ""
			dev = ""
			for (i = 2; i <= NF; i++) {
				if ($i == "via" && i + 1 <= NF && gw == "") {
					gw = $(i + 1)
					i++
				} else if ($i == "dev" && i + 1 <= NF && dev == "") {
					dev = $(i + 1)
					i++
				}
			}
			print gw "\t" dev
			exit
		}
	')
	gateway=$(printf '%s\n' "${default_route_info}" | awk -F '\t' '{ print $1 }')
	default_dev=$(printf '%s\n' "${default_route_info}" | awk -F '\t' '{ print $2 }')
	[ -n "${gateway}" ] || [ -n "${default_dev}" ] || fail "could not determine IPv4 default gateway or device"
	/usr/sbin/ip -4 addr replace "${addr}" dev wg0
	/usr/sbin/ip link set wg0 up
	if [ -n "${gateway}" ]; then
		/usr/sbin/ip -4 route replace "${peer_ip}/32" via "${gateway}"
	else
		/usr/sbin/ip -4 route replace "${peer_ip}/32" dev "${default_dev}"
	fi
	# Defense in depth: a stale default via wg0 from a previous life must
	# never survive setup (DNS-only contract, gate S1).
	/usr/sbin/ip -4 route del default dev wg0 2>/dev/null || true
	if [ "$#" -eq 0 ]; then
		# Elect: first well-known resolver answering through the tunnel
		# wins (Cloudflare first: warp-native; Quad9 fallback).
		elected=""
		for candidate in 1.1.1.1 1.0.0.1 9.9.9.9; do
			/usr/sbin/ip -4 route replace "${candidate}/32" dev wg0
			set +e
			dns_probe "${candidate}"
			probe_rc=$?
			set -e
			if [ "${probe_rc}" -eq 0 ]; then
				elected="${candidate}"
			else
				/usr/sbin/ip -4 route del "${candidate}/32" dev wg0 2>/dev/null || true
			fi
			[ -n "${elected}" ] && break
		done
		[ -n "${elected}" ] || fail "no DNS resolver answers through wg0 (fail-closed)"
		set -- "${elected}"
	fi
	for resolver in "$@"; do
		set +e
		valid_resolver "${resolver}"
		resolver_rc=$?
		set -e
		[ "${resolver_rc}" -eq 0 ] || fail "invalid resolver IP: ${resolver}"
		/usr/sbin/ip -4 route replace "${resolver}/32" dev wg0
	done
	# The sandbox stub (kresd forward path) has FIXED upstreams
	# (1.1.1.1/1.0.0.1, see defaultStubUpstreamPrimary/Secondary): they
	# need tunnel routes regardless of the election outcome, or the stub
	# falls back to direct WAN DNS and dies on the fail-closed drops
	# (observed live: stub UDP timeouts -> warp racing never settles).
	# Written to the resolvers file too, so teardown removes them.
	for stub_upstream in 1.1.1.1 1.0.0.1; do
		/usr/sbin/ip -4 route replace "${stub_upstream}/32" dev wg0
	done
	printf '%s\n' "$@" 1.1.1.1 1.0.0.1 >"${resolvers_file}"
	# Pin every tunneled destination to the main table (peer + resolvers),
	# deduplicated: re-adding an identical rule fails under set -e, and an
	# unpinned destination is shadowed the moment warp's tunnels establish.
	pinned=" ${peer_ip} "
	pin_main_table "${peer_ip}"
	while IFS= read -r pin_ip || [ -n "${pin_ip}" ]; do
		[ -n "${pin_ip}" ] || continue
		case "${pinned}" in
		*" ${pin_ip} "*) ;;
		*)
			pin_main_table "${pin_ip}"
			pinned="${pinned}${pin_ip} "
			;;
		esac
	done <"${resolvers_file}"
	install_shim "$1"
	;;
--verify)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --verify"
	# The first handshake starts only once data is queued, and the
	# stimulus below was just sent by BringUp: allow slow peers a few
	# seconds across retries instead of failing on one instant sample.
	attempt=0
	while [ "${attempt}" -lt 5 ]; do
		handshakes=$(/usr/bin/wg show wg0 latest-handshakes || true)
		if printf '%s\n' "${handshakes}" | awk '$2 > 0 { seen = 1 } END { exit !seen }'; then
			exit 0
		fi
		attempt=$((attempt + 1))
		sleep 2
	done
	fail "no WireGuard peer handshake observed"
	;;
--status)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --status"
	# Read-only snapshot for the startup dossier: presence, addresses,
	# peer endpoint, latest-handshake epoch and transfer counters as one
	# JSON object. Exit 0 even when the interface is absent (absence is
	# data: retired-by-design); nonzero only when the inspection tools
	# themselves fail.
	/usr/bin/python3 -c '
import json, subprocess, sys
def run(*argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except Exception as exc:
        sys.exit("tool failed: %s (%s)" % (argv[0], exc))
link = run("/usr/sbin/ip", "-j", "link", "show", "wg0")
if link.returncode != 0:
    print(json.dumps({"interface": "wg0", "present": False}))
    sys.exit(0)
try:
    link_flags = [flag for iface in json.loads(link.stdout or "[]") for flag in iface.get("flags", [])]
except ValueError:
    sys.exit("ip link parse failed")
doc = {"interface": "wg0", "present": True, "up": "UP" in link_flags, "peer_configured": False,
       "addresses": [], "peer_endpoint": None, "latest_handshake_epoch": 0,
       "transfer_rx_bytes": 0, "transfer_tx_bytes": 0}
r = run("/usr/sbin/ip", "-j", "addr", "show", "wg0")
if r.returncode != 0:
    sys.exit("ip addr failed")
try:
    decoded = json.loads(r.stdout or "[]")
except ValueError:
    sys.exit("ip addr parse failed")
for iface in decoded:
    for info in iface.get("addr_info", []):
        if info.get("family") in ("inet", "inet6") and info.get("local") and info.get("scope") != "link":
            doc["addresses"].append("%s/%s" % (info["local"], info["prefixlen"]))
def first_fields(*argv):
    r = run("/usr/bin/wg", "show", "wg0", *argv)
    if r.returncode != 0:
        sys.exit("wg show %s failed" % " ".join(argv))
    parts = r.stdout.split()
    return parts[1:] if parts else []
peers = run("/usr/bin/wg", "show", "wg0", "peers")
if peers.returncode != 0:
    sys.exit("wg show peers failed")
doc["peer_configured"] = bool(peers.stdout.split())
endpoint = first_fields("endpoints")
if endpoint:
    doc["peer_endpoint"] = endpoint[0]
handshake = first_fields("latest-handshakes")
if handshake:
    try:
        doc["latest_handshake_epoch"] = int(handshake[0])
    except ValueError:
        sys.exit("handshake parse failed")
transfer = first_fields("transfer")
if len(transfer) >= 2:
    try:
        doc["transfer_rx_bytes"] = int(transfer[0])
        doc["transfer_tx_bytes"] = int(transfer[1])
    except ValueError:
        sys.exit("transfer parse failed")
print(json.dumps(doc, sort_keys=True))
'
	;;
--teardown)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --teardown"
	# Atomicity = fail-closed: routes AND shim die together, so no orphan
	# shim can survive wg0 and fall back to WAN DNS (B2-A proof).
	# Config parsing must be non-fatal here: a corrupt wg0.conf or an
	# unresolvable peer hostname must never skip resolver/pin/shim cleanup.
	if [ -r "${conf}" ]; then
		set +e
		peer_ip=$(
			set -e
			read_config
			printf '%s\n' "${peer_ip}"
		)
		read_rc=$?
		set -e
		if [ "${read_rc}" -eq 0 ] && [ -n "${peer_ip}" ]; then
			/usr/sbin/ip -4 route del "${peer_ip}/32" 2>/dev/null || true
			unpin_main_table "${peer_ip}"
		fi
	fi
	if [ -r "${resolvers_file}" ]; then
		while IFS= read -r resolver || [ -n "${resolver}" ]; do
			[ -n "${resolver}" ] || continue
			/usr/sbin/ip -4 route del "${resolver}/32" dev wg0 2>/dev/null || true
			unpin_main_table "${resolver}"
		done <"${resolvers_file}"
		rm -f "${resolvers_file}"
	fi
	remove_shim
	;;
--transport-up)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --transport-up"
	if [ -f /run/wg/wg0-transport.conf ] && [ -r /run/wg/wg0-transport.conf ]; then
		:
	elif [ -f /etc/wireguard/wg0.conf ] && [ -r /etc/wireguard/wg0.conf ]; then
		:
	else
		fail "cannot read /etc/wireguard/wg0.conf or /run/wg/wg0-transport.conf"
	fi
	transport up
	;;
--transport-teardown)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --transport-teardown"
	# Idempotent and conf-independent: works with the conf file gone.
	transport teardown
	;;
*) fail "usage: wdns-wg-setup [--dns-only [resolver...]|--verify|--teardown|--status|--transport-up|--transport-teardown]" ;;
esac

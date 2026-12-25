#!/bin/sh
# Root helper for the WireGuard transport (WIREGUARD_ENABLED=true): wg0
# addressing and routing from the mounted wg-quick configuration, its
# teardown, and a read-only status snapshot.
set -eu

fail() {
	printf '%s\n' "wdns-wg-setup: $*" >&2
	exit 1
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
--status)
	[ "$#" -eq 1 ] || fail "usage: wdns-wg-setup --status"
	# Read-only snapshot: presence, addresses,
	# peer endpoint, latest-handshake epoch and transfer counters as one
	# JSON object. Exit 0 even when the interface is absent (absence is
	# data); nonzero only when the inspection tools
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
*) fail "usage: wdns-wg-setup [--status|--transport-up|--transport-teardown]" ;;
esac

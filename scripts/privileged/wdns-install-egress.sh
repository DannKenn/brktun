#!/bin/sh
# wdns-install-egress: privileged egress policy installer for brktun.
#
# Verifies a root-owned snapshot of a controller-rendered strict egress policy
# (with optional operator-declared RFC1918 / 100.64.0.0/10 / fc00::/7 local
# network and local DNS exceptions, Hev UDP relay ports, the pinned underlay
# gateway and configured route next hops), installs it root-owned 0644 at /etc/wdns/egress.nft, and loads it
# atomically with `nft -f`. /etc/wdns/bootstrap.nft is also accepted, but may
# differ from the installed file only by underlay gateway and route pin rules.
set -eu

die() {
	echo "wdns-install-egress: $1" >&2
	exit "${2:-1}"
}

[ "$#" -eq 2 ] || die "usage: wdns-install-egress <staged-src> /etc/wdns/{egress,bootstrap}.nft" 1
src=$1
dst=$2

eff_dst=${WDNS_EGRESS_DST:-/etc/wdns/egress.nft}
if [ -z "${WDNS_EGRESS_DST:-}" ]; then
	case "${dst}" in
	/etc/wdns/egress.nft | /etc/wdns/bootstrap.nft)
		eff_dst=${dst}
		;;
	*)
		die "refusing dst ${dst} (must be /etc/wdns/egress.nft or /etc/wdns/bootstrap.nft)" 1
		;;
	esac
else
	[ "${dst}" = "${eff_dst}" ] || die "refusing dst ${dst} (fixed to ${eff_dst})" 1
fi

case "${src}" in
/tmp/wdns-egress-*) ;;
*) die "refusing src ${src} (outside /tmp/wdns-egress- staging)" 1 ;;
esac
[ -f "${src}" ] || die "refusing unreadable src ${src}" 2

tmp=$(mktemp /tmp/wdns-egress-verify-XXXXXX) || die "snapshot failed" 1
staged_dst=""
backup=""
trap 'rm -f "${tmp}" "${staged_dst}" "${backup}"' EXIT INT TERM
chmod 0600 "${tmp}" || die "snapshot chmod failed" 1
cp "${src}" "${tmp}" || die "snapshot copy failed" 1

/usr/bin/python3 - "${tmp}" "${eff_dst}" <<'PYEOF' || exit 1
import ipaddress
import os
import re
import sys

path, installed_path = sys.argv[1], sys.argv[2]
try:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read(131072)
except OSError as exc:
    sys.stderr.write(f"wdns-install-egress: cannot read snapshot: {exc}\n")
    sys.exit(1)

# Rendered rules must have exactly the shapes the controller produces.
OFF_TUNNEL = r'oifname != \{ "lo", "CloudflareWARP" \} ct direction original'
PORTS = r"(?P<first>[1-9][0-9]{0,4})(?:-(?P<last>[1-9][0-9]{0,4}))?"
PIN_RULES = (
    re.compile(rf'\t\tmeta skuid 0 meta nfproto ipv4 {OFF_TUNNEL} rt ip nexthop != (?P<gw>[0-9.]+) drop comment "wdns-underlay-pin"'),
    re.compile(rf'\t\tmeta skuid 0 meta nfproto ipv6 {OFF_TUNNEL} drop comment "wdns-underlay-pin"'),
)
# Route pins only ever drop: a scoped match list and an optional next hop.
PIN_TARGET = r"(?:\{ [0-9a-f.:/, ]+ \}|[0-9a-f.:/]+)"
ROUTE_RULES = (
    re.compile(
        rf"\t\tmeta nfproto ipv[46] {OFF_TUNNEL}(?: ip6? daddr (?:!= )?{PIN_TARGET})+"
        rf'(?: rt ip6? nexthop != [0-9a-f.:]+)? drop comment "wdns-route-pin"'
    ),
)
HEV_RULES = (
    re.compile(rf'\t\tudp dport {PORTS} accept comment "wdns-hev-udp"'),
    re.compile(rf'\t\tskuid "warp" udp sport {PORTS} ct direction reply ct state established accept comment "wdns-hev-udp"'),
)


PIN_MARKS = ("wdns-underlay-pin", "wdns-route-pin")


def valid_rendered(line):
    if "wdns-underlay-pin" in line:
        patterns = PIN_RULES
    elif "wdns-route-pin" in line:
        patterns = ROUTE_RULES
    else:
        patterns = HEV_RULES
    match = next(filter(None, (p.fullmatch(line) for p in patterns)), None)
    if match is None:
        return False
    fields = match.groupdict()
    if fields.get("gw"):
        try:
            ipaddress.IPv4Address(fields["gw"])
        except ValueError:
            return False
    if fields.get("first"):
        first = int(fields["first"])
        if not first <= int(fields["last"] or first) <= 65535:
            return False
    return True


for line in raw.split("\n"):
    if any(mark in line for mark in PIN_MARKS + ("wdns-hev-udp",)) and not valid_rendered(line):
        sys.stderr.write("wdns-install-egress: malformed rendered rule\n")
        sys.exit(1)

if os.path.basename(installed_path) == "bootstrap.nft":

    def unpinned(text):
        return [line for line in text.split("\n") if not any(mark in line for mark in PIN_MARKS)]

    try:
        with open(installed_path, "r", encoding="utf-8") as fh:
            installed = fh.read(131072)
    except OSError as exc:
        sys.stderr.write(f"wdns-install-egress: cannot read installed bootstrap policy: {exc}\n")
        sys.exit(1)
    if unpinned(raw) != unpinned(installed):
        sys.stderr.write("wdns-install-egress: bootstrap policy may differ only by underlay gateway and route pin rules\n")
        sys.exit(1)
    sys.exit(0)

active_lines = []
for line in raw.splitlines():
    stripped = line.split("#", 1)[0].strip()
    if stripped:
        active_lines.append(stripped)
active = "\n".join(active_lines)

if re.search(r"\bdelete\b", active):
    sys.stderr.write("wdns-install-egress: policy contains forbidden delete statement\n")
    sys.exit(1)

required_markers = [
    "add table inet wdns_egress",
    "flush table inet wdns_egress",
    "table inet wdns_egress {",
    'udp dport 53 oifname != { "lo", "CloudflareWARP" } drop',
    'tcp dport 53 oifname != { "lo", "CloudflareWARP" } drop',
    'skuid "warp" drop',
]
for marker in required_markers:
    if marker not in active:
        sys.stderr.write(f"wdns-install-egress: missing required invariant marker: {marker}\n")
        sys.exit(1)

vip_udp_strict = "udp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } drop"
vip_tcp_strict = "tcp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } drop"
vip_udp_stub = 'udp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } oifname != "CloudflareWARP" drop'
vip_tcp_stub = 'tcp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } oifname != "CloudflareWARP" drop'

if vip_udp_strict in active and vip_tcp_strict in active:
    idx_vip_udp = active.index(vip_udp_strict)
    idx_vip_tcp = active.index(vip_tcp_strict)
elif vip_udp_stub in active and vip_tcp_stub in active:
    idx_vip_udp = active.index(vip_udp_stub)
    idx_vip_tcp = active.index(vip_tcp_stub)
else:
    sys.stderr.write("wdns-install-egress: missing required Cloudflare VIP port-53 drop markers\n")
    sys.exit(1)

idx_p53_udp = active.index('udp dport 53 oifname != { "lo", "CloudflareWARP" } drop')
idx_p53_tcp = active.index('tcp dport 53 oifname != { "lo", "CloudflareWARP" } drop')
idx_final_drop = active.rindex('skuid "warp" drop')

if not (idx_vip_udp < idx_vip_tcp < idx_p53_udp < idx_p53_tcp < idx_final_drop):
    sys.stderr.write("wdns-install-egress: strict rule ordering invariant violated\n")
    sys.exit(1)

for local_dns_rule in (
    'skuid "warp" ip daddr @wdns_local_dns udp dport 53 oifname != "CloudflareWARP" accept',
    'skuid "warp" ip daddr @wdns_local_dns tcp dport 53 oifname != "CloudflareWARP" accept',
    'skuid "warp" ip6 daddr @wdns_local_dns6 udp dport 53 oifname != "CloudflareWARP" accept',
    'skuid "warp" ip6 daddr @wdns_local_dns6 tcp dport 53 oifname != "CloudflareWARP" accept',
):
    if local_dns_rule in active:
        idx = active.index(local_dns_rule)
        if not (idx_vip_tcp < idx < idx_p53_udp):
            sys.stderr.write("wdns-install-egress: local DNS rule outside allowed position\n")
            sys.exit(1)

for local_net_rule in (
    'skuid "warp" ip daddr @wdns_local_nets oifname != "CloudflareWARP" accept',
    'skuid "warp" ip6 daddr @wdns_local_nets6 oifname != "CloudflareWARP" accept',
):
    if local_net_rule in active:
        idx = active.index(local_net_rule)
        if not (idx_p53_tcp < idx < idx_final_drop):
            sys.stderr.write("wdns-install-egress: local network rule outside allowed position\n")
            sys.exit(1)

allowed_supernets = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
]

for match in re.finditer(r"set\s+(wdns_local_(?:nets6?|dns6?))\s*\{", active):
    set_name = match.group(1)
    tail = active[match.end():]
    elem_match = re.search(r"\A\s*type\s+ipv[46]_addr(?:\s+flags\s+interval)?\s+elements\s*=\s*\{([^}]*)\}\s*\}", tail, re.DOTALL)
    if not elem_match:
        sys.stderr.write(f"wdns-install-egress: set {set_name} has invalid layout or no elements\n")
        sys.exit(1)
    for token in elem_match.group(1).split(","):
        item = token.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=True) if "/" in item else ipaddress.ip_network(ipaddress.ip_address(item))
        except ValueError:
            sys.stderr.write(f"wdns-install-egress: invalid element {item} in {set_name}\n")
            sys.exit(1)
        if not any(net.version == sup.version and net.subnet_of(sup) for sup in allowed_supernets):
            sys.stderr.write(f"wdns-install-egress: element {item} in {set_name} is outside allowed local ranges\n")
            sys.exit(1)
PYEOF

if [ "${WDNS_EGRESS_SKIP_NFT:-}" != "1" ]; then
	/usr/sbin/nft -c -f "${tmp}" || die "nft check failed" 1
fi

dst_dir=$(dirname "${eff_dst}")
staged_dst=$(mktemp "${dst_dir}/.wdns-egress-install-XXXXXX") || die "stage failed" 1
cp "${tmp}" "${staged_dst}" || die "copy failed" 1
chmod 0644 "${staged_dst}" || die "chmod failed" 1
cmp -s "${tmp}" "${staged_dst}" || die "read-back mismatch after install" 1

if [ -f "${eff_dst}" ]; then
	backup=$(mktemp "${dst_dir}/.wdns-egress-backup-XXXXXX") || die "backup stage failed" 1
	cp -p "${eff_dst}" "${backup}" || die "backup copy failed" 1
fi

mv -f "${staged_dst}" "${eff_dst}" || die "atomic install failed" 1
staged_dst=""

if [ "${WDNS_EGRESS_SKIP_NFT:-}" != "1" ]; then
	if ! /usr/sbin/nft -f "${eff_dst}"; then
		if [ -n "${backup}" ] && [ -f "${backup}" ]; then
			mv -f "${backup}" "${eff_dst}" 2>/dev/null || true
			backup=""
		fi
		die "nft load failed" 1
	fi
fi
exit 0

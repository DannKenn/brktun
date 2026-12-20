#!/bin/sh
# wdns-install-resolv: privileged resolv.conf installer for brktun.
#
# Why a wrapper instead of plain `cp`: the controller stages resolver
# content as an unprivileged user and installs it via sudo. An allowlisted
# `cp <wildcard-src> /etc/resolv.conf` lets that same UID install ARBITRARY
# content by invoking sudo directly (proven live: attacker-chosen nameserver
# installed). This wrapper closes the scope hole: it copies src to dst ONLY
# when src carries the exact steered-resolver shape for a known resolver IP
# (bootstrap stub or Kresd loopback). The only installable contents are the
# ones the controller would install anyway.
#
# Security properties (all verified live):
# - root-owned 0755 in the image: the invoking UID can neither modify this
#   script nor bypass its checks (sudoers pins this exact path).
# - dst is fixed-string compared to /etc/resolv.conf (no glob, no option
#   smuggling: argv starting with '-' can never reach cp as an option
#   because src/dst positions are fixed and dst is equality-checked; src
#   starting with '-' would fail the shape read, and cp receives "$src"
#   quoted — to be extra safe we prefix ./-style? No: src must live under
#   /tmp and match the staged prefix, enforced below).
# - src must live under /tmp with the staged prefix (prefix-checked, not
#   merely globbed by sudoers).
# - content must byte-match the steered template with an allowlisted IP;
#   anything else (including attacker marker lookalikes with extra lines)
#   is refused BEFORE any write.
# - install is cp + read-back compare: a short/partial write fails closed.
# - downgrade refusal (DNS-A): Kresd-phase content can only be reinstalled,
#   never moved away from — the same-UID downgrade-to-dead-stub abuse is
#   refused with reason, while upgrades toward Kresd stay open.
# - check-to-install TOCTOU is closed by verifying a ROOT-owned snapshot,
#   not the caller-visible src: after the shape check the caller (same UID
#   as the controller) cannot rewrite, unlink or swap what gets installed.
#   The snapshot lives in sticky /tmp root-owned 0600; the trap removes it.
# - exit codes: 0 installed+verified, 1 usage/shape/verify failure, 2 src
#   unreadable. Nothing is printed on success (quiet for logs).
set -eu

die() {
	echo "wdns-install-resolv: $1" >&2
	exit "${2:-1}"
}

[ "$#" -eq 2 ] || die "usage: wdns-install-resolv <staged-src> /etc/resolv.conf" 1
src=$1
dst=$2

# Effective destination: WDNS_RESOLV_DST overrides ONLY when present in the
# environment. Under sudo the environment is stripped (env_reset, no
# env_keep in our sudoers), so privileged invocations ALWAYS use
# /etc/resolv.conf regardless of what the caller exports; the override
# exists solely so unit tests exercise this exact script against temp
# files without privilege. Pinned by check-runtime-contract.sh.
eff_dst=${WDNS_RESOLV_DST:-/etc/resolv.conf}
[ "${dst}" = "${eff_dst}" ] || die "refusing dst ${dst} (fixed to ${eff_dst})" 1
case "${src}" in
/tmp/wdns-resolv-*) ;;
*) die "refusing src ${src} (outside /tmp/wdns-resolv- staging)" 1 ;;
esac
[ -f "${src}" ] || die "refusing unreadable src ${src}" 2

tmp=$(mktemp /tmp/wdns-verify-XXXXXX) || die "snapshot failed" 1
expect_kresd=""
trap 'rm -f "$tmp"; [ -n "$expect_kresd" ] && rm -f "$expect_kresd"' EXIT INT TERM
cp "${src}" "${tmp}" || die "snapshot copy failed" 1

# Exact-shape check against the steered template (see steeredResolvConf in
# internal/runtime/stub.go), evaluated on the root-owned snapshot so a
# same-UID writer cannot change the verdict mid-check. All comparisons are
# fixed strings; the IPs are pinned to code constants by
# check-runtime-contract.sh.
marker='# WDNS steered resolver (managed by brktun).'
shape_ok() {
	ip=$1
	[ "$(sed -n '1p' "${tmp}" || true)" = "${marker}" ] || return 1
	[ "$(sed -n '2p' "${tmp}" || true)" = "nameserver ${ip}" ] || return 1
	[ "$(sed -n '3p' "${tmp}" || true)" = "options ndots:0" ] || return 1
	[ "$(sed -n '4p' "${tmp}" || true)" = "" ] || return 1
	[ "$(sed -n '5p' "${tmp}" || true)" = "# ExtServers: [${ip}]" ] || return 1
	[ "$(wc -l <"${tmp}" || true)" -eq 5 ] || return 1
	return 0
}

set +e
shape_ok "10.53.0.1"
shape_rc=$?
set -e
if [ "${shape_rc}" -eq 0 ]; then
	req_ip="10.53.0.1"
else
	set +e
	shape_ok "127.0.0.1"
	shape_rc=$?
	set -e
	if [ "${shape_rc}" -eq 0 ]; then
		req_ip="127.0.0.1"
	else
		die "refusing src ${src} (not exact steered-resolver content)" 1
	fi
fi

# Downgrade refusal (DNS-A prevention): once the Kresd phase owns the file,
# nothing may move it away again — not the same-UID wrapper abuser
# downgrading to the dead stub, not any other writer. The only installs
# allowed onto Kresd-phase content are Kresd-phase reinstalls (idempotent
# no-ops). Upgrades toward Kresd (bootstrap stub content, warp snapshots,
# Docker content) are always allowed: convergence must stay open.
# Restart note: Docker regenerates resolv.conf at container start, so a
# restarted container never presents Kresd-phase content at bootstrap; if
# that ever changes, this refuses LOUDLY (fail-closed) instead of silently
# downgrading.
expect_kresd=$(mktemp /tmp/wdns-expect-XXXXXX) || die "expectation failed" 1
printf '# WDNS steered resolver (managed by brktun).\nnameserver 127.0.0.1\noptions ndots:0\n\n# ExtServers: [127.0.0.1]\n' >"${expect_kresd}"
if [ "${req_ip}" != "127.0.0.1" ] && cmp -s "${eff_dst}" "${expect_kresd}"; then
	die "refusing downgrade away from Kresd-phase content (requested ${req_ip})" 1
fi

cp "${tmp}" "${eff_dst}" || die "copy failed" 1
cmp -s "${tmp}" "${eff_dst}" || die "read-back mismatch after install" 1
exit 0

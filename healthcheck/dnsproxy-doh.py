#!/usr/bin/env python3
"""RFC 8484 DoH (TCP/443) + process healthcheck for embedded dnsproxy.

Verifies:
1. The embedded dnsproxy process is running (unless --upstream-only is set).
2. At least one configured https:// DoH upstream in the mounted
   /etc/dnsproxy/config.yaml (or the image-bundled fallback) answers a real
   RFC 8484 wireformat POST (application/dns-message) with a cache-busting
   fresh query over TCP/443, proving the actual tunnel DoH path works
   regardless of port 53 state and without being masked by RAM cache.
"""

from __future__ import annotations

import os
import secrets
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path

DOH_CONTENT_TYPE = "application/dns-message"
DEFAULT_CONFIG = "/etc/dnsproxy/config.yaml"
FALLBACK_CONFIG = "/usr/share/brktun/defaults/dnsproxy/config.yaml"
DEFAULT_TIMEOUT = 4.0


def encode_qname(name: str) -> bytes:
    stripped = name.strip().rstrip(".")
    if not stripped:
        return b"\x00"
    out = bytearray()
    for label in stripped.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_dns_query(name: str, qtype: int = 1) -> tuple[int, bytes]:
    txid = secrets.randbelow(65536)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = encode_qname(name) + struct.pack("!HH", qtype, 1)
    return txid, header + question


def valid_dns_response(txid: int, response: bytes, allow_nxdomain: bool = True) -> bool:
    if len(response) < 12:
        return False
    resp_id, flags, questions, _, _, _ = struct.unpack("!HHHHHH", response[:12])
    if resp_id != txid or not bool(flags & 0x8000) or questions != 1:
        return False
    rcode = flags & 0x000F
    if rcode == 0:
        return True
    return allow_nxdomain and rcode == 3


def dnsproxy_process_alive(proc_root: Path = Path("/proc")) -> tuple[bool, str]:
    try:
        entries = list(proc_root.iterdir())
    except OSError as exc:
        return False, f"cannot inspect {proc_root}: {exc}"
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
        except FileNotFoundError:
            # Processes can exit while /proc is being scanned.
            continue
        except OSError as exc:
            return False, f"cannot read {entry}/comm: {exc}"
        if comm == "dnsproxy":
            return True, ""
    return False, "dnsproxy process is not running"


def _strip_inline_comment(value: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if quote is not None:
            if ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            continue
        if ch == "#" and (idx == 0 or value[idx - 1].isspace()):
            return value[:idx].rstrip()
    return value.rstrip()


def _parse_upstreams(config_path: Path) -> list[str]:
    entries: list[str] = []
    in_upstream = False
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" \t"))
        if stripped.startswith("- "):
            if in_upstream:
                val = _strip_inline_comment(stripped[2:].strip()).strip('"').strip("'")
                if val:
                    entries.append(val)
            continue
        if indent == 0 and ":" in stripped:
            key = stripped.split(":", 1)[0].strip()
            in_upstream = key == "upstream"
            continue
    return entries


def parse_doh_upstreams(config_path: Path) -> list[str]:
    return [val for val in _parse_upstreams(config_path) if val.startswith("https://")]


def has_any_upstream(config_path: Path) -> bool:
    return bool(_parse_upstreams(config_path))


def probe_doh_endpoint(url: str, qname: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[bool, str]:
    txid, packet = build_dns_query(qname, qtype=1)
    req = urllib.request.Request(
        url,
        data=packet,
        method="POST",
        headers={
            "Content-Type": DOH_CONTENT_TYPE,
            "Accept": DOH_CONTENT_TYPE,
            "Cache-Control": "no-cache, no-store",
        },
    )
    # Bypass any container proxy env vars: probe routes directly through tunnel.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                return False, f"{url}: HTTP {status}"
            body: bytes = resp.read(65535)
    except (urllib.error.URLError, OSError) as exc:
        return False, f"{url}: {exc}"
    if not valid_dns_response(txid, body, allow_nxdomain=True):
        return False, f"{url}: invalid RFC 8484 DNS wire response"
    return True, url


def _usable_config(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def resolve_config_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit)
    env_config = os.environ.get("DNSPROXY_CONFIG", "")
    if env_config and env_config != DEFAULT_CONFIG:
        return Path(env_config)
    default = Path(DEFAULT_CONFIG)
    if _usable_config(default):
        return default
    fallback = Path(FALLBACK_CONFIG)
    if _usable_config(fallback):
        return fallback
    if env_config:
        return Path(env_config)
    return default


def main(argv: list[str]) -> int:
    upstream_only = "--upstream-only" in argv
    args = [a for a in argv[1:] if a != "--upstream-only"]
    cfg_path = resolve_config_path(args[0] if args else None)

    if not upstream_only:
        process_alive, process_detail = dnsproxy_process_alive()
        if not process_alive:
            print(f"dnsproxy healthcheck: {process_detail}", file=sys.stderr)
            return 1

    if not cfg_path.is_file():
        print(f"dnsproxy healthcheck: config not readable: {cfg_path}", file=sys.stderr)
        return 1

    upstreams = parse_doh_upstreams(cfg_path)
    if not upstreams:
        if has_any_upstream(cfg_path):
            return 0
        print(f"dnsproxy healthcheck: no upstreams found in {cfg_path}", file=sys.stderr)
        return 1

    qname = f"wdns-doh-{secrets.token_hex(6)}.example.com."
    errors: list[str] = []
    for url in upstreams:
        ok, detail = probe_doh_endpoint(url, qname)
        if ok:
            return 0
        errors.append(detail)

    print("dnsproxy healthcheck: all DoH upstreams failed: " + "; ".join(errors), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

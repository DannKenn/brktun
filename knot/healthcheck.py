#!/usr/bin/env python3
import random
import socket
import struct
import sys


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


def packet(name: str = ".") -> tuple[int, bytes]:
    transaction_id = random.randrange(0, 65536)
    query = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    qtype = 2 if name.strip() in ("", ".") else 1
    query += encode_qname(name) + struct.pack("!HH", qtype, 1)
    return transaction_id, query


def valid_detail(transaction_id: int, response: bytes) -> tuple[bool, str]:
    if len(response) < 12:
        return False, f"short response ({len(response)} bytes)"
    response_id, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", response[:12])
    if response_id != transaction_id:
        return False, f"transaction id mismatch: got {response_id}, want {transaction_id}"
    if not flags & 0x8000:
        return False, "response QR bit is not set"
    if questions != 1:
        return False, f"question count {questions}, want 1"
    # Root NS exists: SERVFAIL/NXDOMAIN or an empty answer cannot prove DNS readiness.
    rcode = flags & 0x000F
    if rcode != 0:
        return False, f"DNS rcode {rcode} (want NOERROR)"
    if answers == 0:
        return False, "empty answer section"
    return True, ""


def valid(transaction_id: int, response: bytes) -> bool:
    ok, _ = valid_detail(transaction_id, response)
    return ok


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise OSError("short DNS TCP response")
        chunks.extend(chunk)
    return bytes(chunks)


def udp(host: str, port: int, name: str = ".") -> tuple[bool, str]:
    transaction_id, query = packet(name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.sendto(query, (host, port))
            response, _ = sock.recvfrom(4096)
    except OSError as exc:
        return False, f"UDP query to {host}:{port} failed: {exc}"
    ok, detail = valid_detail(transaction_id, response)
    if not ok:
        return False, f"UDP response from {host}:{port} invalid: {detail}"
    return True, ""


def tcp(host: str, port: int, name: str = ".") -> tuple[bool, str]:
    transaction_id, query = packet(name)
    try:
        with socket.create_connection((host, port), timeout=2.0) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            length = struct.unpack("!H", recv_exact(sock, 2))[0]
            response = recv_exact(sock, length)
    except OSError as exc:
        return False, f"TCP query to {host}:{port} failed: {exc}"
    ok, detail = valid_detail(transaction_id, response)
    if not ok:
        return False, f"TCP response from {host}:{port} invalid: {detail}"
    return True, ""


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 53
    name = sys.argv[3] if len(sys.argv) > 3 else "."
    udp_ok, udp_detail = udp(host, port, name)
    tcp_ok, tcp_detail = tcp(host, port, name)
    if not udp_ok:
        print(f"knot healthcheck: {udp_detail}", file=sys.stderr)
    if not tcp_ok:
        print(f"knot healthcheck: {tcp_detail}", file=sys.stderr)
    return 0 if udp_ok and tcp_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
OSCAR/ICQ health check for kicq.ru
Protocol flow confirmed from PCAP:
  1. SERVER → CLIENT  ch1: hello (00000001)
  2. CLIENT → SERVER  ch1: login TLVs (roasted password)
  3. SERVER → CLIENT  ch4: success = UIN + BOS addr + auth cookie
                           failure = error TLV 0x0008
  4. CLIENT → SERVER  ch4: disconnect
"""

import socket
import struct

HOST    = "kicq.ru"
PORT    = 5190
UIN     = "1234567890xxx"  # Replace by your real KICQ UIN
PASS    = "my strong password" #Replace by your real password
TIMEOUT = 10

# ── FLAP primitives ───────────────────────────────────────────────────────────

def flap(channel: int, seq: int, data: bytes) -> bytes:
    return struct.pack("!BBHH", 0x2A, channel, seq, len(data)) + data

def read_flap(sock: socket.socket) -> tuple[int, bytes]:
    hdr = _recv_exact(sock, 6)
    if hdr[0] != 0x2A:
        raise ValueError(f"Bad FLAP start byte: {hdr[0]:#x}")
    channel = hdr[1]
    length  = struct.unpack("!H", hdr[4:6])[0]
    return channel, _recv_exact(sock, length)

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Server closed connection")
        buf += chunk
    return buf

def tlv(t: int, v: bytes) -> bytes:
    return struct.pack("!HH", t, len(v)) + v

def parse_tlvs(data: bytes, offset: int = 0) -> dict[int, bytes]:
    result, pos = {}, offset
    while pos + 4 <= len(data):
        t, l = struct.unpack("!HH", data[pos:pos+4])
        result[t] = data[pos+4:pos+4+l]
        pos += 4 + l
    return result

# ── Password encoding ─────────────────────────────────────────────────────────

def roast(password: str) -> bytes:
    tbl = bytes([0xF3,0x26,0x81,0xC4,0x39,0x86,0xDB,0x92,
                 0x71,0xA3,0xB9,0xE6,0x53,0x7A,0x95,0x7C])
    return bytes(ord(c) ^ tbl[i % len(tbl)] for i, c in enumerate(password))

# ── Login frame — exact clone of ICQ 2000b as seen in PCAP ───────────────────

def build_login_frame(uin: str, password: str) -> bytes:
    payload = (
        struct.pack("!I", 1)                             # FLAP version
        + tlv(0x0001, uin.encode())                      # UIN
        + tlv(0x0002, roast(password))                   # roasted password
        + tlv(0x0003, b"ICQ Inc. - Product of ICQ (TM).2000b.4.65.1.3281.85")
        + tlv(0x0016, struct.pack("!H", 0x010A))         # client id
        + tlv(0x0017, struct.pack("!H", 0x0004))         # major = 4
        + tlv(0x0018, struct.pack("!H", 0x0041))         # minor = 65
        + tlv(0x0019, struct.pack("!H", 0x0001))         # lesser = 1
        + tlv(0x001A, struct.pack("!H", 0x0CD1))         # build = 3281
        + tlv(0x0014, struct.pack("!I", 0x00000055))     # distrib code
        + tlv(0x000F, b"en")                             # language
        + tlv(0x000E, b"us")                             # country
    )
    return flap(1, 1, payload)

# ── Error code table ──────────────────────────────────────────────────────────

AUTH_ERRORS = {
    0x0001: "Invalid nick or password",
    0x0004: "Incorrect password",
    0x0005: "Mismatch nick/password",
    0x0008: "Deleted account",
    0x0011: "Suspended account",
    0x0014: "Too many clients from same IP",
    0x001C: "Rate limit exceeded",
    0x0020: "Invalid nick or password",
}

# ── Main check ────────────────────────────────────────────────────────────────

def check_icq(host: str, port: int, uin: str, password: str) -> bool:
    with socket.create_connection((host, port), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)

        # Step 1: consume server hello
        ch, payload = read_flap(s)
        assert ch == 1, f"Expected ch1 hello, got ch{ch}"

        # Step 2: send login (channel 1, roasted password)
        s.sendall(build_login_frame(uin, password))

        # Step 3: read response — success and errors both arrive on channel 4
        ch, payload = read_flap(s)
        tlvs = parse_tlvs(payload)

        if ch == 4:
            if 0x0008 in tlvs:
                code = struct.unpack("!H", tlvs[0x0008])[0]
                desc = AUTH_ERRORS.get(code, "Unknown error")
                print(f"Auth error {code:#06x}: {desc}")
                return False
            if 0x0005 in tlvs or 0x0001 in tlvs:
                try:
                    s.sendall(flap(4, 2, b""))  # clean disconnect
                except OSError:
                    pass
                return True

        return False


if __name__ == "__main__":
    try:
        ok = check_icq(HOST, PORT, UIN, PASS)
        print()
        if ok:
            print("SUCCESS: Server UP — login handshake succeeded")
        else:
            print("ERROR: Authentication error: Server UP but login rejected")
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        print(f"\nERROR: Server DOWN or unreachable: {e}")

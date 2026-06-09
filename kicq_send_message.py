#!/usr/bin/env python3
"""
OSCAR/ICQ message sender for kicq.ru

Flow (confirmed from PCAP):
  Phase 1 — Auth server (port 5190):
    1. SERVER → CLIENT  ch1: hello
    2. CLIENT → SERVER  ch1: login TLVs (roasted password)
    3. SERVER → CLIENT  ch4: BOS address + auth cookie

  Phase 2 — BOS server (redirected host:port):
    4. SERVER → CLIENT  ch1: hello
    5. CLIENT → SERVER  ch1: FLAP version + TLV(0x0006, cookie)
    6. SERVER → CLIENT  ch2: SNAC(0x0001,0x0003) server ready
    7. CLIENT → SERVER  ch2: SNAC(0x0001,0x0017) client families
    8. SERVER → CLIENT  ch2: SNAC(0x0001,0x0018) server versions
    9. CLIENT → SERVER  ch2: SNAC(0x0001,0x0006) rate info request
   10. SERVER → CLIENT  ch2: SNAC(0x0001,0x0007) rate info
   11. CLIENT → SERVER  ch2: SNAC(0x0001,0x0008) rate info ack
   12. CLIENT → SERVER  ch2: SNAC(0x0001,0x000e) request self info
   13. CLIENT → SERVER  ch2: SNAC(0x0004,0x0002) set ICBM params
   14. SERVER → CLIENT  ch2: SNAC(0x0001,0x000f) self info (session ready)
   15. CLIENT → SERVER  ch2: SNAC(0x0004,0x0006) send message (ch1 ICBM)
   16. SERVER → CLIENT  ch2: SNAC(0x0004,0x000c) message ack
   17. CLIENT → SERVER  ch4: disconnect (empty FLAP)
"""

import os
import socket
import struct

HOST    = "kicq.ru"
PORT    = 5190
UIN     = "111111111111"
PASS    = "strong-password"
TO_UIN  = "222222222222"
MESSAGE = "Test message from 111111111111 to 222222222222"
TIMEOUT = 15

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

# ── TLV helpers ───────────────────────────────────────────────────────────────

def tlv(t: int, v: bytes) -> bytes:
    return struct.pack("!HH", t, len(v)) + v

def parse_tlvs(data: bytes, offset: int = 0) -> dict[int, bytes]:
    result, pos = {}, offset
    while pos + 4 <= len(data):
        t, l = struct.unpack("!HH", data[pos:pos+4])
        result[t] = data[pos+4:pos+4+l]
        pos += 4 + l
    return result

# ── SNAC helpers ──────────────────────────────────────────────────────────────

_snac_seq = 0

def snac(family: int, subtype: int, body: bytes, req_id: int = 0) -> bytes:
    global _snac_seq
    _snac_seq += 1
    header = struct.pack("!HHHI", family, subtype, 0x0000, req_id or _snac_seq)
    return header + body

def read_snac(payload: bytes) -> tuple[int, int, int, bytes]:
    """Returns (family, subtype, req_id, body)."""
    family, subtype, _flags, req_id = struct.unpack("!HHHI", payload[:10])
    return family, subtype, req_id, payload[10:]

# ── Password roasting ─────────────────────────────────────────────────────────

def roast(password: str) -> bytes:
    tbl = bytes([0xF3,0x26,0x81,0xC4,0x39,0x86,0xDB,0x92,
                 0x71,0xA3,0xB9,0xE6,0x53,0x7A,0x95,0x7C])
    return bytes(ord(c) ^ tbl[i % len(tbl)] for i, c in enumerate(password))

# ── Phase 1: authenticate, get BOS address + cookie ──────────────────────────

def authenticate(uin: str, password: str) -> tuple[str, int, bytes]:
    """Returns (bos_host, bos_port, cookie)."""
    print(f"[*] Connecting to auth server {HOST}:{PORT} ...")
    with socket.create_connection((HOST, PORT), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)

        ch, _ = read_flap(s)
        assert ch == 1

        payload = (
            struct.pack("!I", 1)
            + tlv(0x0001, uin.encode())
            + tlv(0x0002, roast(password))
            + tlv(0x0003, b"ICQ Inc. - Product of ICQ (TM).2000b.4.65.1.3281.85")
            + tlv(0x0016, struct.pack("!H", 0x010A))
            + tlv(0x0017, struct.pack("!H", 0x0004))
            + tlv(0x0018, struct.pack("!H", 0x0041))
            + tlv(0x0019, struct.pack("!H", 0x0001))
            + tlv(0x001A, struct.pack("!H", 0x0CD1))
            + tlv(0x0014, struct.pack("!I", 0x00000055))
            + tlv(0x000F, b"en")
            + tlv(0x000E, b"us")
        )
        s.sendall(flap(1, 1, payload))

        ch, data = read_flap(s)
        assert ch == 4, f"Expected ch4 response, got ch{ch}"

        tlvs = parse_tlvs(data)

        if 0x0008 in tlvs:
            code = struct.unpack("!H", tlvs[0x0008])[0]
            raise RuntimeError(f"Auth failed, error code {code:#06x}")

        assert 0x0005 in tlvs, "No BOS address in auth response"
        assert 0x0006 in tlvs, "No cookie in auth response"

        bos_addr = tlvs[0x0005].decode()
        cookie   = tlvs[0x0006]

        bos_host, bos_port_str = bos_addr.rsplit(":", 1)
        bos_port = int(bos_port_str)

        print(f"[+] Auth OK — BOS: {bos_addr}")
        return bos_host, bos_port, cookie

# ── Receive SNACs until we find the one we want ───────────────────────────────

def recv_until(sock: socket.socket, want_family: int, want_sub: int,
               limit: int = 30) -> tuple[int, bytes]:
    """
    Read FLAP frames until we get SNAC(want_family, want_sub).
    All other SNACs are logged and discarded.
    Returns (req_id, body) of the matching SNAC.
    """
    for _ in range(limit):
        ch, payload = read_flap(sock)
        if ch == 4:
            raise ConnectionError("Server sent disconnect during negotiation")
        if ch != 2:
            continue
        fam, sub, req_id, body = read_snac(payload)
        print(f"    [snac] {fam:#06x}/{sub:#06x}", end="")
        if fam == want_family and sub == want_sub:
            print(" ✓")
            return req_id, body
        print()
    raise RuntimeError(f"Never received SNAC {want_family:#06x}/{want_sub:#06x}")

# ── Phase 2: connect to BOS, negotiate, send message ─────────────────────────

def send_message(bos_host: str, bos_port: int, cookie: bytes,
                 to_uin: str, message: str) -> None:

    print(f"[*] Connecting to BOS {bos_host}:{bos_port} ...")
    with socket.create_connection((bos_host, bos_port), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)
        seq = [1]

        def send_snac(family: int, subtype: int, body: bytes, req_id: int = 0) -> None:
            seq[0] += 1
            s.sendall(flap(2, seq[0], snac(family, subtype, body, req_id)))

        # ── BOS hello + cookie ────────────────────────────────────────────────
        ch, _ = read_flap(s)
        assert ch == 1
        seq[0] += 1
        s.sendall(flap(1, seq[0], struct.pack("!I", 1) + tlv(0x0006, cookie)))
        print("[*] Sent BOS cookie")

        # ── SNAC(0x0001,0x0003) server ready ──────────────────────────────────
        recv_until(s, 0x0001, 0x0003)
        print("[*] Server ready")

        # ── SNAC(0x0001,0x0017) client families ───────────────────────────────
        families = struct.pack("!HHHHHHHHHHHHHHHHHHHH",
            0x0001, 0x0004,
            0x0013, 0x0004,
            0x0002, 0x0001,
            0x0003, 0x0001,
            0x0015, 0x0001,
            0x0004, 0x0001,
            0x0006, 0x0001,
            0x0009, 0x0001,
            0x000a, 0x0001,
            0x000b, 0x0001,
        )
        send_snac(0x0001, 0x0017, families)

        # ── SNAC(0x0001,0x0018) server versions ───────────────────────────────
        recv_until(s, 0x0001, 0x0018)

        # ── SNAC(0x0001,0x0006) request rate limits ───────────────────────────
        send_snac(0x0001, 0x0006, b"")

        # ── SNAC(0x0001,0x0007) rate limits reply ─────────────────────────────
        recv_until(s, 0x0001, 0x0007)

        # ── SNAC(0x0001,0x0008) ack all rate classes ──────────────────────────
        send_snac(0x0001, 0x0008, struct.pack("!HHHHH", 1, 2, 3, 4, 5))

        # ── SNAC(0x0001,0x000e) request own info ──────────────────────────────
        send_snac(0x0001, 0x000E, b"")

        # ── SNAC(0x0004,0x0002) set ICBM params ───────────────────────────────
        send_snac(0x0004, 0x0002, struct.pack("!HIHHHI",
            0x0000,   # channel
            0x0000,   # flags
            0x1f40,   # max message snac size (8000)
            0x03e7,   # max sender warning level
            0x03e7,   # max receiver warning level
            0x0000,   # min message interval
        ))

        # ── Wait for SNAC(0x0001,0x000f) own info = session ready ─────────────
        print("[*] Waiting for session ready ...")
        recv_until(s, 0x0001, 0x000f)
        print("[+] Session ready")

        # ── SNAC(0x0004,0x0006) send ICBM channel 1 message ──────────────────
        msg_cookie = os.urandom(8)
        sn         = to_uin.encode()
        text       = message.encode("utf-8")

        features  = bytes([0x01, 0x01, 0x01, 0x02])
        feat_tlv  = struct.pack("!HH", 0x0501, len(features)) + features
        inner     = struct.pack("!HH", 0x0000, 0x0000) + text   # charset=ASCII
        text_tlv  = struct.pack("!HH", 0x0101, len(inner)) + inner
        msg_block = feat_tlv + text_tlv

        icbm_body = (
            msg_cookie
            + struct.pack("!H", 0x0001)        # channel 1
            + bytes([len(sn)]) + sn
            + tlv(0x0002, msg_block)            # message data
            + struct.pack("!HH", 0x0003, 0)    # request server ack
        )
        send_snac(0x0004, 0x0006, icbm_body)
        print(f"[*] Message sent to UIN {to_uin}")

        # ── Wait for SNAC(0x0004,0x000c) delivery ack ─────────────────────────
        print("[*] Waiting for delivery ack ...")
        recv_until(s, 0x0004, 0x000c)
        print("[+] Message delivery acknowledged by server")

        # ── Clean disconnect ──────────────────────────────────────────────────
        seq[0] += 1
        s.sendall(flap(4, seq[0], b""))
        print("[*] Disconnected cleanly")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        bos_host, bos_port, cookie = authenticate(UIN, PASS)
        send_message(bos_host, bos_port, cookie, TO_UIN, MESSAGE)
        print()
        print("SUCCESS: Message sent")
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        print(f"\nERROR: Network error: {e}")
    except RuntimeError as e:
        print(f"\nERROR: {e}")

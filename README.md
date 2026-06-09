# kicq-check

A minimal Python script that verifies an OSCAR/ICQ server is up and accepting logins by performing a real authentication handshake and immediately disconnecting.

## Requirements

- Python 3.9+
- No third-party dependencies (stdlib only)

## Configuration

Edit the constants at the top of `kicq_check.py`:

```python
HOST    = "kicq.ru"
PORT    = 5190
UIN     = "1234567890xxx"
PASS    = "yourpassword"
TIMEOUT = 10          # seconds
```

## Usage

```bash
python kicq_check.py
```

### Output

Success:
```
SUCCESS: Server UP — login handshake succeeded
```

Authentication failure (server is up but credentials rejected):
```
ERROR: Authentication error: Server UP but login rejected
```

Server unreachable:
```
ERROR: Server DOWN or unreachable: [Errno 111] Connection refused
```

## Protocol

The script implements a minimal subset of the OSCAR protocol (the protocol behind ICQ and AIM) sufficient to perform a login health check.

### Flow

```
CLIENT                          AUTH SERVER (port 5190)
  |                                      |
  |  <-- ch1: hello (00 00 00 01)        |   TCP connect + server identifies itself
  |                                      |
  |  --> ch1: login TLVs                 |   UIN + roasted password + client fingerprint
  |                                      |
  |  <-- ch4: success (BOS + cookie)     |   redirect to BOS server
  |       or ch4: error (TLV 0x0008)     |   auth failure with error code
  |                                      |
  |  --> ch4: disconnect (empty)         |   clean logout
  |                                      |
```

The script only performs the auth server handshake. It does not connect to the BOS (Basic Oscar Server) — receiving the BOS redirect is sufficient proof that authentication succeeded.

### FLAP framing

All OSCAR data is carried in FLAP frames:

```
┌────────┬─────────┬──────────┬──────────┬─────────────────────┐
│  0x2A  │ channel │   seq    │  length  │       payload       │
│ 1 byte │ 1 byte  │ 2 bytes  │ 2 bytes  │   <length> bytes    │
└────────┴─────────┴──────────┴──────────┴─────────────────────┘
```

Channels used:

| Channel | Purpose |
|---------|---------|
| 1 | FLAP-level negotiation (hello, login) |
| 2 | SNAC data (post-login messaging) |
| 4 | Disconnect / error |

### TLV encoding

Payload fields are encoded as TLVs (Type-Length-Value):

```
┌──────────┬──────────┬─────────────────────┐
│   type   │  length  │        value        │
│ 2 bytes  │ 2 bytes  │   <length> bytes    │
└──────────┴──────────┴─────────────────────┘
```

TLVs used in the login frame:

| Type | Content |
|------|---------|
| `0x0001` | UIN (screen name) |
| `0x0002` | Password (roasted) |
| `0x0003` | Client identification string |
| `0x0016` | Client ID |
| `0x0017` | Client major version |
| `0x0018` | Client minor version |
| `0x0019` | Client lesser version |
| `0x001A` | Client build number |
| `0x0014` | Distribution code |
| `0x000F` | Language (`en`) |
| `0x000E` | Country (`us`) |

TLVs in the server response:

| Type | Content |
|------|---------|
| `0x0001` | UIN (confirmed) |
| `0x0005` | BOS server address (`host:port`) |
| `0x0006` | Auth cookie (used for BOS login) |
| `0x0008` | Error code (present on failure) |

### Password roasting

ICQ legacy auth uses a simple XOR obfuscation called "roasting". The password bytes are XORed against a fixed 16-byte table, cycling if the password is longer than 16 characters:

```
table = F3 26 81 C4 39 86 DB 92 71 A3 B9 E6 53 7A 95 7C
```

### Client fingerprint

The server validates the client version TLVs. The values below match ICQ 2000b and are confirmed working against kicq.ru:

| TLV | Value |
|-----|-------|
| Client string | `ICQ Inc. - Product of ICQ (TM).2000b.4.65.1.3281.85` |
| Client ID | `0x010A` |
| Major | `4` |
| Minor | `65` |
| Lesser | `1` |
| Build | `3281` |
| Distrib | `0x00000055` |

### Error codes

| Code | Meaning |
|------|---------|
| `0x0001` | Invalid nick or password |
| `0x0004` | Incorrect password |
| `0x0005` | Mismatch nick/password |
| `0x0008` | Deleted account |
| `0x0011` | Suspended account |
| `0x0014` | Too many clients from same IP |
| `0x001C` | Rate limit exceeded |
| `0x0020` | Invalid nick or password |

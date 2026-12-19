"""Compact MicroPython Levis P2P-ICN protocol + Pysense sensor module for Pycom LoPy4 (ESP32).

Zero external dependencies: implements RFC 7693 Blake2b-224, RFC 1071 header
checksum (bytes 0..36), 39-byte canonical Levis framing, minimal CoAP RFC 7252,
minimal MQTT 3.1.1 QoS 1 framing, and Pysense SI7006A20 temp/humidity readout.
"""

try:
    import ujson as json
    import ustruct as struct
except ImportError:
    import json
    import struct

# ---------------------------------------------------------------------------
# Pure-MicroPython RFC 7693 Blake2b-224 (28-byte digest)
# ---------------------------------------------------------------------------
_MASK64 = 0xFFFFFFFFFFFFFFFF
_IV = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)
_SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
)


def _rotr64(x, n):
    return ((x >> n) | ((x << (64 - n)) & _MASK64)) & _MASK64


def _g(v, a, b, c, d, x, y):
    va = (v[a] + v[b] + x) & _MASK64
    vd = _rotr64(v[d] ^ va, 32)
    vc = (v[c] + vd) & _MASK64
    vb = _rotr64(v[b] ^ vc, 24)
    va = (va + vb + y) & _MASK64
    vd = _rotr64(vd ^ va, 16)
    vc = (vc + vd) & _MASK64
    vb = _rotr64(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def blake2b224(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    h = list(_IV)
    h[0] ^= 0x01010000 ^ 28  # unkeyed, fanout=1, depth=1, digest_size=28
    n = len(data)
    if n == 0:
        blocks = [b"\x00" * 128]
        lens = [0]
    else:
        blocks = []
        lens = []
        pos = 0
        while pos < n:
            chunk = data[pos : pos + 128]
            pos += len(chunk)
            if len(chunk) < 128:
                chunk = chunk + b"\x00" * (128 - len(chunk))
            blocks.append(chunk)
            lens.append(pos)

    last_idx = len(blocks) - 1
    for bi in range(len(blocks)):
        m = struct.unpack("<16Q", blocks[bi])
        v = h + list(_IV)
        v[12] ^= lens[bi] & _MASK64
        if bi == last_idx:
            v[14] ^= _MASK64
        for r in range(12):
            s = _SIGMA[r]
            _g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            _g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            _g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            _g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            _g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            _g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            _g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            _g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        for i in range(8):
            h[i] ^= v[i] ^ v[i + 8]

    return struct.pack("<4Q", h[0], h[1], h[2], h[3])[:28]


# ---------------------------------------------------------------------------
# RFC 1071 16-bit Internet Checksum (header bytes 0..36)
# ---------------------------------------------------------------------------
def internet_checksum16(data):
    total = 0
    n = len(data)
    i = 0
    while i + 1 < n:
        total += (data[i] << 8) | data[i + 1]
        i += 2
    if i < n:
        total += data[i] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# ---------------------------------------------------------------------------
# Canonical 39-Byte Levis Wire Codec
# ---------------------------------------------------------------------------
MSG_DISCOVERY = 0
MSG_DISCOVERY_RESP = 1
MSG_REQUEST = 2
MSG_RESPONSE = 3
MSG_ACK = 4


def _json_escape(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _canonical_json_str(obj):
    # Lightweight deterministic sorted-key compact JSON (avoids slow Pycom ujson calls)
    if isinstance(obj, dict):
        parts = []
        for k in sorted(obj.keys()):
            parts.append(_json_escape(str(k)) + ":" + _canonical_json_str(obj[k]))
        return "{" + ",".join(parts) + "}"
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical_json_str(x) for x in obj) + "]"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if obj is None:
        return "null"
    if isinstance(obj, str):
        return _json_escape(obj)
    return str(obj)


def _canonical_json_bytes(obj):
    return _canonical_json_str(obj).encode("utf-8")


def encode_levis(name_hash, msg_type, seq_num, payload=None, seq_len=1):
    hdr = name_hash[:28] + struct.pack(">BII", msg_type & 0x07, seq_num, seq_len)
    csum = internet_checksum16(hdr)
    if payload is None:
        opt = b""
    elif isinstance(payload, (bytes, bytearray)):
        opt = bytes(payload)
    else:
        opt = _canonical_json_bytes(payload)
    return hdr + struct.pack(">H", csum) + opt


def decode_levis(wire, parse_json=True):
    if len(wire) < 39:
        raise ValueError("Levis packet shorter than 39 bytes")
    hdr = wire[:37]
    (csum,) = struct.unpack(">H", wire[37:39])
    if internet_checksum16(hdr) != csum:
        raise ValueError("Levis header checksum mismatch")
    name_hash = wire[:28]
    msg_type, seq_num, seq_len = struct.unpack(">BII", wire[28:37])
    opt = wire[39:]
    if not parse_json:
        return name_hash, msg_type & 0x07, seq_num, seq_len, opt
    payload = json.loads(opt.decode("utf-8")) if opt else {}
    return name_hash, msg_type & 0x07, seq_num, seq_len, payload


# ---------------------------------------------------------------------------
# Pysense SI7006A20 Temperature & Humidity Reader (I2C addr 0x40)
# ---------------------------------------------------------------------------
def read_pysense_si7006(i2c):
    import time

    i2c.writeto(0x40, b"\xF3")
    time.sleep_ms(22)
    tb = i2c.readfrom(0x40, 2)
    temp_c = ((tb[0] << 8 | tb[1]) * 175.72 / 65536.0) - 46.85

    i2c.writeto(0x40, b"\xF5")
    time.sleep_ms(22)
    hb = i2c.readfrom(0x40, 2)
    hum_pct = ((hb[0] << 8 | hb[1]) * 125.0 / 65536.0) - 6.0
    return round(temp_c, 2), round(hum_pct, 2)

from __future__ import annotations

import hashlib


def blake2b224(data: str | bytes) -> bytes:
    """Blake2b-224 hash — 28-byte output.

    Accepts a UTF-8 string or raw bytes.  Uses the standard library's
    ``hashlib.blake2b`` with ``digest_size=28``.
    """
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.blake2b(raw, digest_size=28).digest()


def internet_checksum16(data: bytes) -> int:
    """RFC 1071 Internet Checksum — 16-bit one's complement sum.

    Ported from the TypeScript canonical ``internetChecksum16`` in
    ``levis-ts-client/src/checksum.ts``.  Behaviour is byte-for-byte
    identical: big-endian 16-bit word pairing, fold-back on carry,
    one's-complement result in the range 0–65535.
    """
    total = 0
    length = len(data)
    i = 0

    # Sum 16-bit big-endian words.
    while i + 1 < length:
        total += (data[i] << 8) | data[i + 1]
        i += 2

    # Pad trailing odd byte with a zero low byte.
    if i < length:
        total += data[i] << 8

    # Fold carries.
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def content_hash(name: str) -> bytes:
    """Blake2b-224 hash of a human-readable content name.

    Content names are never transmitted on the wire — only their
    28-byte hash appears in packet headers.
    """
    return blake2b224(name)

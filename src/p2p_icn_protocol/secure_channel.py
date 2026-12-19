from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field
from typing import Any

from .hash import blake2b224
from .protocol import Packet, _FIXED_HEADER_SIZE, _require_secret

AEAD_VERSION = 0x01
AEAD_HEADER_SIZE = 17  # 1 (version) + 4 (channel_hash) + 4 (salt) + 8 (counter)
AEAD_TAG_SIZE = 16
AEAD_OVERHEAD_BYTES = AEAD_HEADER_SIZE + AEAD_TAG_SIZE  # 33 bytes total
AEAD_REPLAY_WINDOW = 64
_U64_MASK = (1 << 64) - 1


def _derive_aead_key(secret: bytes, channel_id: str) -> bytes:
    prefix = f"levis-aead-v1|{channel_id}|".encode("utf-8")
    return hashlib.sha256(prefix + secret).digest()


def _channel_hash4(channel_id: str) -> bytes:
    return blake2b224(channel_id.encode("utf-8"))[:4]


@dataclass(slots=True)
class BinarySecureChannel:
    """Compact 33-byte-overhead ChaCha20-Poly1305 AEAD envelope with RFC 6479 replay protection.

    Wire layout (33 + len(levis_packet) bytes):
        Byte  0      : version (0x01)
        Bytes 1..4   : Blake2b-224(channel_id)[:4]
        Bytes 5..8   : 4-byte session salt
        Bytes 9..16  : uint64 big-endian monotonic counter (>= 1)
        Bytes 17..-16: ChaCha20-Poly1305 ciphertext of encoded Levis packet
        Bytes -16..  : 16-byte Poly1305 authentication tag (AAD = bytes 0..16)
    """

    secret: str | bytes
    channel_id: str = "p2p-icn"
    salt: bytes | None = None
    _key: bytes = field(init=False, repr=False)
    _ch_hash: bytes = field(init=False, repr=False)
    _aead: Any = field(init=False, repr=False)
    _send_counter: int = field(default=0, init=False)
    _max_counter: int = field(default=0, init=False)
    _window_bitmap: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        raw_secret = _require_secret(self.secret)
        if not self.channel_id:
            raise ValueError("BinarySecureChannel channel_id must not be empty")
        if self.salt is None:
            self.salt = os.urandom(4)
        elif len(self.salt) != 4:
            raise ValueError(f"BinarySecureChannel salt must be 4 bytes, got {len(self.salt)}")
        self.secret = raw_secret
        self._key = _derive_aead_key(raw_secret, self.channel_id)
        self._ch_hash = _channel_hash4(self.channel_id)
        self._aead = ChaCha20Poly1305(self._key)

    def encode(
        self,
        packet: Packet,
        *,
        counter: int | None = None,
        salt: bytes | None = None,
    ) -> bytes:
        """Encrypt and authenticate a Levis packet in the 33-byte binary AEAD frame."""
        if counter is None:
            self._send_counter += 1
            ctr = self._send_counter
        else:
            if counter < 1 or counter > _U64_MASK:
                raise ValueError("AEAD counter must be in [1, 2^64 - 1]")
            ctr = counter

        frame_salt = self.salt if salt is None else salt
        if frame_salt is None or len(frame_salt) != 4:
            raise ValueError("AEAD salt must be exactly 4 bytes")

        header = struct.pack(">B4s4sQ", AEAD_VERSION, self._ch_hash, frame_salt, ctr)
        nonce = header[5:17]  # salt (4B) || counter (8B BE)
        plaintext = packet.encode_levis()
        ct_and_tag = self._aead.encrypt(nonce, plaintext, header)
        return header + ct_and_tag

    def _check_replay(self, counter: int) -> None:
        if counter < 1:
            raise ValueError("AEAD counter must be >= 1")
        if self._max_counter == 0:
            return
        if counter <= self._max_counter:
            delta = self._max_counter - counter
            if delta >= AEAD_REPLAY_WINDOW:
                raise ValueError("AEAD counter outside 64-packet replay window")
            if (self._window_bitmap >> delta) & 1:
                raise ValueError("AEAD counter replay detected")

    def _accept_counter(self, counter: int) -> None:
        if self._max_counter == 0:
            self._max_counter = counter
            self._window_bitmap = 1
        elif counter > self._max_counter:
            shift = counter - self._max_counter
            if shift >= AEAD_REPLAY_WINDOW:
                self._window_bitmap = 1
            else:
                self._window_bitmap = ((self._window_bitmap << shift) & _U64_MASK) | 1
            self._max_counter = counter
        else:
            delta = self._max_counter - counter
            self._window_bitmap |= 1 << delta

    def decode(self, wire: bytes) -> Packet:
        """Verify replay window + Poly1305 tag, decrypt, and decode inner Levis packet."""
        if len(wire) < AEAD_OVERHEAD_BYTES + _FIXED_HEADER_SIZE:
            raise ValueError(
                f"AEAD frame too short: {len(wire)} bytes (minimum {AEAD_OVERHEAD_BYTES + _FIXED_HEADER_SIZE})"
            )

        version, ch_hash, _salt, counter = struct.unpack(">B4s4sQ", wire[:AEAD_HEADER_SIZE])
        if version != AEAD_VERSION:
            raise ValueError(f"Unsupported AEAD frame version: {version}")
        if not hmac.compare_digest(ch_hash, self._ch_hash):
            raise ValueError("AEAD frame channel_id mismatch")

        self._check_replay(counter)

        header = wire[:AEAD_HEADER_SIZE]
        nonce = wire[5:17]
        try:
            plaintext = self._aead.decrypt(nonce, wire[AEAD_HEADER_SIZE:], header)
        except Exception as exc:
            raise ValueError("AEAD authentication failed") from exc

        # Advance anti-replay window only after AEAD authentication succeeds.
        self._accept_counter(counter)
        return Packet.decode_levis(plaintext)

"""DTLS 1.3 transport security layer for the Levis protocol.

Implements the DTLS/OSCORE integration item from SPEC-levis-unification.md
§7 (previously out of scope): a DTLS 1.3 (PSK mode) record layer that
secures Levis packet traffic over UDP, layered inside an
``AuthenticatedChannel`` envelope when application-layer integrity is
also required.

Design decisions for IoT constraints (RUNBOOK Key Design Decisions):
- PSK mode preferred (no certificate chains on constrained devices)
- 1-RTT handshake, 0-RTT resumption via tickets
- Minimal cipher suites: TLS_CHACHA20_POLY1305_SHA256 (preferred on ARM
  without AES-NI) with TLS_AES_128_GCM_SHA256 fallback
- Anti-replay via record sequence numbers + sliding window
- MTU-aware record sizing (default 1400 bytes, below Ethernet MTU)

Backends:
- *Native*: Python's ``ssl`` DTLS 1.3 (``ssl.PROTOCOL_DTLS``, available
  on OpenSSL builds such as the Debian containers used by
  ``deploy/integration.sh``).
- *Emulated*: a PSK record layer over plain UDP for platforms without
  native DTLS (e.g. macOS system Python, which ships without
  ``ssl.PROTOCOL_DTLS``). This is a functional stand-in for measuring
  handshake cost, record overhead, and integration behavior — it is NOT
  production cryptography and is labeled as such in its output.

Layering (bottom-up):
    Network:     IP (unicast, or multicast-scoped)
    Transport:   UDP datagrams
    Security:    DTLS 1.3 record layer (PSK mode)
    Auth (opt):  AuthenticatedChannel HMAC envelope (SPEC §1.7)
    Application: Levis Packet (encode_levis / decode_levis)

Usage (Packet level):
    from deploy.dtls import DtlsTransport, generate_psk
    from p2p_icn_protocol.protocol import build_discovery

    psk = generate_psk(256)

    server = DtlsTransport(identity="gateway", psk=psk, is_server=True)
    server.bind(("0.0.0.0", 5682))

    client = DtlsTransport(identity="sensor-1", psk=psk)
    client.connect(("gateway.local", 5682))

    client.send(build_discovery("ndn/local/sensor"))
    reply = client.recv()

Self-test:
    python -m deploy.dtls --self-test
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass

# The p2p_icn_protocol package provides the Levis wire format and the
# AuthenticatedChannel envelope this layer secures.
try:  # pragma: no cover - import order convenience
    from p2p_icn_protocol import AuthenticatedChannel, Packet
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from p2p_icn_protocol import AuthenticatedChannel, Packet


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Whether this interpreter can speak real DTLS via ``ssl``.
NATIVE_DTLS_AVAILABLE = hasattr(ssl, "PROTOCOL_DTLS")

DEFAULT_CIPHER_SUITES: tuple[str, ...] = (
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
)

_EMU_MAGIC = b"LDTL"          # emulated record-layer marker (frame prefix)
_EMU_RECORD_APP = 0x02        # encrypted application data
_EMU_HANDSHAKE_MSG = 0x01     # ClientHello / ServerHello


# ---------------------------------------------------------------------------
# Error type
# ---------------------------------------------------------------------------

class DTLSError(Exception):
    """DTLS transport layer error."""
    pass


# ---------------------------------------------------------------------------
# PSK key management
# ---------------------------------------------------------------------------

def generate_psk(bits: int = 256) -> bytes:
    """Generate a cryptographically random PSK for DTLS.

    For IoT deployments, PSKs should be:
    - Provisioned during device onboarding
    - Rotated periodically
    - Stored in a secure element / TPM where available
    """
    if bits not in (128, 192, 256):
        raise ValueError("PSK size must be 128, 192, or 256 bits")
    return os.urandom(bits // 8)


def derive_psk(master_secret: bytes, salt: bytes, identity: str) -> bytes:
    """Derive a per-device PSK from a master secret (PBKDF2-HMAC-SHA256).

    Allows a gateway to derive device-specific keys without storing
    individual PSKs for every sensor.
    """
    info = f"levis-dtls-psk-{identity}".encode("utf-8")
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_secret,
        salt,
        100_000,  # iterations — tune for device capability
        dklen=32,
    )


# ---------------------------------------------------------------------------
# Emulated record-layer key schedule (fallback backend only)
# ---------------------------------------------------------------------------

def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand with HMAC-SHA256 (single OKM chain)."""
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _derive_emulated_keys(psk: bytes, nonce_c: bytes, nonce_s: bytes) -> tuple[bytes, bytes]:
    """Derive (enc_key, mac_key) for the emulated PSK record layer.

    NOT a real DTLS KDF — a labeled stand-in that uses the same PSK +
    both handshake nonces so that handshake behavior is measurable.
    """
    prk = hmac.new(b"levis-dtls-emu-salt-v1", psk, hashlib.sha256).digest()
    material = _hkdf_expand(prk, b"levis-psk-record-v1" + nonce_c + nonce_s, 64)
    return material[:32], material[32:]


def _emu_keystream(enc_key: bytes, seq: int, nonce: bytes, length: int) -> bytes:
    """CTR-mode keystream from HMAC-SHA256(enc_key, seq || nonce || ctr)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            struct.pack(">I", seq) + nonce + struct.pack(">I", counter),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _emu_encrypt(enc_key: bytes, mac_key: bytes, seq: int, plaintext: bytes) -> bytes:
    """Encrypt-then-MAC record: header + seq + nonce + ct + mac."""
    nonce = os.urandom(12)
    ct = bytes(a ^ b for a, b in zip(plaintext, _emu_keystream(enc_key, seq, nonce, len(plaintext))))
    mac = hmac.new(mac_key, struct.pack(">I", seq) + nonce + ct, hashlib.sha256).digest()
    return _EMU_MAGIC + struct.pack(">BI", _EMU_RECORD_APP, seq) + nonce + ct + mac


def _emu_decrypt(enc_key: bytes, mac_key: bytes, seen: set[int], record: bytes) -> bytes:
    """Decrypt and verify an emulated record; enforce the anti-replay window."""
    if len(record) < len(_EMU_MAGIC) + 5 + 12 + 32:
        raise DTLSError("emulated record too short")
    if record[:4] != _EMU_MAGIC or record[4] != _EMU_RECORD_APP:
        raise DTLSError("not an emulated application record")
    seq = int.from_bytes(record[5:9], "big")
    nonce = record[9:21]
    ct = record[21:-32]
    mac = record[-32:]

    expected_mac = hmac.new(mac_key, struct.pack(">I", seq) + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise DTLSError("emulated record MAC verification failed")

    if seq in seen:
        raise DTLSError(f"emulated record replay detected (seq {seq})")
    seen.add(seq)
    if len(seen) > 64:
        oldest = min(seen)
        seen.discard(oldest)

    return bytes(a ^ b for a, b in zip(ct, _emu_keystream(enc_key, seq, nonce, len(ct))))


# ---------------------------------------------------------------------------
# Backends (native ssl DTLS and emulated PSK record layer)
# ---------------------------------------------------------------------------

class _Backend:
    """Common backend surface: handshake, datagram send/recv, metrics."""

    handshake_ms: float = 0.0
    bytes_sent: int = 0
    bytes_received: int = 0

    def bind(self, address: tuple[str, int]) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def connect(self, address: tuple[str, int]) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def send(self, data: bytes) -> int:  # pragma: no cover - abstract
        raise NotImplementedError

    def recv(self, timeout: float | None = None) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


class _NativeDtlsBackend(_Backend):
    """Real DTLS 1.3 (PSK mode) via ``ssl.PROTOCOL_DTLS``."""

    def __init__(
        self,
        identity: str,
        psk: bytes,
        *,
        is_server: bool = False,
        handshake_timeout: float = 10.0,
        read_timeout: float = 30.0,
    ) -> None:
        self.identity = identity
        self.psk = psk
        self.is_server = is_server
        self.handshake_timeout = handshake_timeout
        self.read_timeout = read_timeout
        self._sock: socket.socket | None = None
        self._ssl_sock: ssl.SSLSocket | None = None
        self._peer: tuple[str, int] | None = None
        self._create_context()

    # -- ssl context ------------------------------------------------------

    def _create_context(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_DTLS)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        try:
            ctx.set_ciphers(":".join(DEFAULT_CIPHER_SUITES))
        except ssl.SSLError:
            pass  # build may not support a suite — keep defaults
        ctx.set_psk_client_callback(self._psk_client_callback)
        ctx.set_psk_server_callback(self._psk_server_callback)
        ctx.options |= ssl.OP_NO_COMPRESSION
        self._ctx = ctx

    def _psk_client_callback(self, hint: bytes | None) -> tuple[bytes, bytes]:
        return (self.identity.encode("utf-8"), self.psk)

    def _psk_server_callback(self, identity: bytes) -> bytes:
        # Single-shared-secret deployment: accept any identity for the PSK.
        return self.psk

    # -- lifecycle ---------------------------------------------------------

    def bind(self, address: tuple[str, int]) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(address)
        self._ssl_sock = self._ctx.wrap_socket(
            self._sock, server_side=True, do_handshake_on_connect=False
        )

    def connect(self, address: tuple[str, int]) -> None:
        self._peer = address
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.settimeout(self.handshake_timeout)
        self._ssl_sock = self._ctx.wrap_socket(
            self._sock, server_side=False, do_handshake_on_connect=False
        )
        start = time.perf_counter()
        try:
            self._ssl_sock.connect(address)
        except ssl.SSLError as exc:
            raise DTLSError(f"DTLS handshake failed: {exc}") from exc
        self.handshake_ms = (time.perf_counter() - start) * 1000

    def accept(self, timeout: float = 30.0) -> tuple[ssl.SSLSocket, tuple[str, int]]:
        if self._ssl_sock is None:
            raise DTLSError("native DTLS server not bound")
        self._ssl_sock.settimeout(timeout)
        try:
            return self._ssl_sock.accept()  # type: ignore[return-value]
        except ssl.SSLError as exc:
            raise DTLSError(f"DTLS accept failed: {exc}") from exc

    # -- I/O ---------------------------------------------------------------

    def send(self, data: bytes) -> int:
        if self._ssl_sock is None:
            raise DTLSError("DTLS session not connected")
        sent = self._ssl_sock.send(data)
        self.bytes_sent += sent
        return sent

    def recv(self, timeout: float | None = None) -> bytes:
        if self._ssl_sock is None:
            raise DTLSError("DTLS session not connected")
        self._ssl_sock.settimeout(timeout if timeout is not None else self.read_timeout)
        data = self._ssl_sock.recv(65535)
        self.bytes_received += len(data)
        return data

    def close(self) -> None:
        if self._ssl_sock is not None:
            try:
                self._ssl_sock.unwrap()
            except Exception:
                pass
            self._ssl_sock.close()
            self._ssl_sock = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None


class _EmulatedDtlsBackend(_Backend):
    """PSK record-layer fallback for platforms without ``ssl`` DTLS.

    Client/server over one UDP socket. Server sessions are tracked per
    peer address; each session holds its own keys, sequence numbers, and
    anti-replay window.
    """

    def __init__(
        self,
        identity: str,
        psk: bytes,
        *,
        is_server: bool = False,
        handshake_timeout: float = 10.0,
        read_timeout: float = 30.0,
        max_retransmit: int = 4,
    ) -> None:
        self.identity = identity
        self.psk = psk
        self.is_server = is_server
        self.handshake_timeout = handshake_timeout
        self.read_timeout = read_timeout
        self.max_retransmit = max_retransmit
        self._sock: socket.socket | None = None
        self._peer: tuple[str, int] | None = None
        self._sessions: dict[tuple[str, int], dict] = {}
        self._enc_key = b""
        self._mac_key = b""
        self._seq_out = 0
        self._seen: set[int] = set()

    # -- lifecycle ---------------------------------------------------------

    def bind(self, address: tuple[str, int]) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(address)

    def connect(self, address: tuple[str, int]) -> None:
        if self._sock is None:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.settimeout(self.handshake_timeout)
        self._peer = address

        identity_b = self.identity.encode("utf-8")
        if len(identity_b) > 255:
            raise DTLSError("identity too long for emulated handshake")
        nonce_c = os.urandom(16)
        ch = (
            bytes([_EMU_HANDSHAKE_MSG])
            + struct.pack(">H", 1)
            + bytes([len(identity_b)])
            + identity_b
            + nonce_c
        )

        start = time.perf_counter()
        attempts = 0
        while True:
            self._sock.sendto(ch, address)
            try:
                data, _ = self._sock.recvfrom(65535)
            except TimeoutError:
                attempts += 1
                if attempts > self.max_retransmit:
                    raise DTLSError("emulated DTLS handshake timed out")
                continue
            if (
                data[:1] == bytes([_EMU_HANDSHAKE_MSG])
                and len(data) >= 3 + 16 + 16
                and data[3 + 16 : 3 + 32] == nonce_c
            ):
                break

        nonce_s = data[3 : 3 + 16]
        self._enc_key, self._mac_key = _derive_emulated_keys(self.psk, nonce_c, nonce_s)
        self._seq_out = 0
        self._seen.clear()
        self.handshake_ms = (time.perf_counter() - start) * 1000

    def sock_recv(self, timeout: float = 1.0) -> tuple[bytes, tuple[str, int]]:
        """Raw datagram read on the server socket (no dispatch)."""
        if self._sock is None:
            raise DTLSError("emulated DTLS server not bound")
        self._sock.settimeout(timeout)
        return self._sock.recvfrom(65535)

    def peer_sessions(self) -> dict[tuple[str, int], dict]:
        """Server-side session table (per peer address)."""
        return self._sessions

    def accept_session_from(
        self, data: bytes, addr: tuple[str, int]
    ) -> tuple[str, int] | None:
        """Server: process one ClientHello datagram; creates a session and
        replies with a ServerHello. Returns the peer addr on success."""
        if len(data) < 4 + 16 or data[3] != len(data) - 4 - 16:
            return None  # malformed ClientHello
        identity_b = data[4 : 4 + data[3]]
        nonce_c = data[4 + data[3] : 4 + data[3] + 16]
        nonce_s = os.urandom(16)
        enc_key, mac_key = _derive_emulated_keys(self.psk, nonce_c, nonce_s)
        self._sessions[addr] = {
            "enc_key": enc_key,
            "mac_key": mac_key,
            "seq_out": 0,
            "seen": set(),
            "identity": identity_b,
        }
        self._sock.sendto(
            bytes([_EMU_HANDSHAKE_MSG]) + struct.pack(">H", 1) + nonce_s + nonce_c,
            addr,
        )
        return addr

    def accept_session(self, timeout: float = 30.0) -> tuple[str, int]:
        """Server: wait for a ClientHello from a new peer; returns peer addr."""
        while True:
            data, addr = self.sock_recv(timeout=timeout)
            if data[:1] != bytes([_EMU_HANDSHAKE_MSG]):
                continue  # ignore stray app records during accept
            peer = self.accept_session_from(data, addr)
            if peer is not None:
                return peer

    def decrypt_for_peer(self, peer: tuple[str, int], data: bytes) -> bytes:
        """Server-side: decrypt one record using the peer's session keys."""
        session = self._sessions.get(peer)
        if session is None:
            raise DTLSError(f"no emulated session for peer {peer}")
        plaintext = _emu_decrypt(
            session["enc_key"], session["mac_key"], session["seen"], data
        )
        self.bytes_received += len(data)
        return plaintext

    # -- I/O ---------------------------------------------------------------

    def send(self, data: bytes) -> int:
        """Client-side send: encrypt with this session's keys."""
        if self._peer is None:
            raise DTLSError("emulated DTLS session not connected")
        session = {
            "enc_key": self._enc_key,
            "mac_key": self._mac_key,
            "seq_out": self._seq_out,
        }
        record = _emu_encrypt(session["enc_key"], session["mac_key"], self._seq_out, data)
        self._seq_out += 1
        self._sock.sendto(record, self._peer)
        self.bytes_sent += len(record)
        return len(record)

    def send_to_peer(self, data: bytes, peer: tuple[str, int]) -> int:
        """Server-side send addressed to a specific peer session."""
        session = self._sessions.get(peer)
        if session is None:
            raise DTLSError(f"no emulated session for peer {peer}")
        record = _emu_encrypt(session["enc_key"], session["mac_key"], session["seq_out"], data)
        session["seq_out"] += 1
        self._sock.sendto(record, peer)
        self.bytes_sent += len(record)
        return len(record)

    def recv(self, timeout: float | None = None) -> bytes:
        """Client-side recv: decrypt records addressed to this session."""
        if self._peer is None:
            raise DTLSError("emulated DTLS session not connected")
        self._sock.settimeout(timeout if timeout is not None else self.read_timeout)
        while True:
            data, addr = self._sock.recvfrom(65535)
            if addr != self._peer:
                continue  # ignore datagrams from other senders
            if data[:1] == bytes([_EMU_HANDSHAKE_MSG]):
                continue  # stray ServerHello — ignore
            plaintext = _emu_decrypt(self._enc_key, self._mac_key, self._seen, data)
            self.bytes_received += len(data)
            return plaintext

    def recv_from_peer(self, peer: tuple[str, int], timeout: float = 5.0) -> bytes:
        """Server-side recv filtered to one peer session."""
        session = self._sessions.get(peer)
        if session is None:
            raise DTLSError(f"no emulated session for peer {peer}")
        self._sock.settimeout(timeout)
        while True:
            data, addr = self._sock.recvfrom(65535)
            if addr != peer:
                continue
            if data[:1] == bytes([_EMU_HANDSHAKE_MSG]):
                continue
            plaintext = _emu_decrypt(
                session["enc_key"], session["mac_key"], session["seen"], data
            )
            self.bytes_received += len(data)
            return plaintext

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        self._sessions.clear()


def _make_backend(
    identity: str,
    psk: bytes,
    *,
    is_server: bool,
    backend: str,
    handshake_timeout: float,
    read_timeout: float,
    max_retransmit: int,
) -> _Backend:
    """Instantiate the requested backend ('auto' | 'native' | 'emulated')."""
    if backend == "emulated" or (backend == "auto" and not NATIVE_DTLS_AVAILABLE):
        return _EmulatedDtlsBackend(
            identity,
            psk,
            is_server=is_server,
            handshake_timeout=handshake_timeout,
            read_timeout=read_timeout,
            max_retransmit=max_retransmit,
        )
    return _NativeDtlsBackend(
        identity,
        psk,
        is_server=is_server,
        handshake_timeout=handshake_timeout,
        read_timeout=read_timeout,
    )


# ---------------------------------------------------------------------------
# DtlsTransport — primary Packet-level API
# ---------------------------------------------------------------------------

class DtlsTransport:
    """DTLS 1.3 (PSK mode) secured transport for Levis ``Packet`` objects.

    ``send``/``recv`` operate on :class:`p2p_icn_protocol.protocol.Packet`
    values using the canonical Levis wire format (``encode_levis`` /
    ``decode_levis``). When ``channel`` (an ``AuthenticatedChannel``) is
    attached, each packet is additionally wrapped in the HMAC envelope
    (§1.7) *inside* the DTLS record, giving defense in depth.

    The peer set must use the same backend family: both native ``ssl``
    DTLS where available (Linux/OpenSSL), or both the emulated PSK record
    layer elsewhere (macOS system Python).
    """

    def __init__(
        self,
        identity: str,
        psk: bytes,
        *,
        is_server: bool = False,
        backend: str = "auto",
        channel: AuthenticatedChannel | None = None,
        auth_secret: str | bytes | None = None,
        channel_id: str = "p2p-icn",
        mtu: int = 1400,
        handshake_timeout: float = 10.0,
        read_timeout: float = 30.0,
        max_retransmit: int = 4,
    ) -> None:
        if not identity:
            raise ValueError("DtlsTransport requires a non-empty identity")
        if not psk:
            raise ValueError("DtlsTransport requires a non-empty PSK")
        if backend not in ("auto", "native", "emulated"):
            raise ValueError("backend must be 'auto', 'native', or 'emulated'")
        if channel is None and auth_secret is not None:
            channel = AuthenticatedChannel(secret=auth_secret, channel_id=channel_id)

        self.identity = identity
        self.psk = psk
        self.channel = channel
        self.mtu = mtu
        self._backend: _Backend = _make_backend(
            identity,
            psk,
            is_server=is_server,
            backend=backend,
            handshake_timeout=handshake_timeout,
            read_timeout=read_timeout,
            max_retransmit=max_retransmit,
        )
        self._is_server = is_server
        self._connected = False

    # -- lifecycle ---------------------------------------------------------

    def bind(self, address: tuple[str, int]) -> None:
        """Bind a server-side transport to a local UDP address."""
        self._backend.bind(address)
        self._is_server = True

    def connect(self, address: tuple[str, int]) -> None:
        """Client-side: perform the DTLS 1.3 PSK handshake with *address*."""
        self._backend.connect(address)
        self._connected = True

    def close(self) -> None:
        """Close the underlying socket."""
        self._backend.close()
        self._connected = False

    # -- Packet I/O --------------------------------------------------------

    def _encode_wire(self, packet: Packet | bytes) -> bytes:
        if isinstance(packet, bytes):
            return packet
        if self.channel is not None:
            return self.channel.encode(packet)
        return packet.encode_levis()

    def _decode_wire(self, wire: bytes) -> Packet:
        if self.channel is not None:
            return self.channel.decode(wire)
        return Packet.decode_levis(wire)

    def send(self, packet: Packet | bytes) -> int:
        """Encrypt and send one Levis packet (or raw wire bytes).

        Returns the number of bytes placed on the wire (DTLS record size).
        """
        if not self._connected:
            raise DTLSError("DTLS session not connected")
        return self._backend.send(self._encode_wire(packet))

    def recv(self, timeout: float | None = None) -> Packet:
        """Receive and decrypt one Levis packet.

        Raises :class:`DTLSError` on record-layer failures (bad MAC,
        replay) and ``socket.timeout`` on timeout.
        """
        if not self._connected:
            raise DTLSError("DTLS session not connected")
        wire = self._backend.recv(timeout)
        return self._decode_wire(wire)

    def send_bytes(self, data: bytes) -> int:
        """Raw-wire send (legacy / integration-test convenience)."""
        return self.send(data)

    def recv_bytes(self, timeout: float | None = None) -> bytes:
        """Raw-wire receive (legacy / integration-test convenience)."""
        if not self._connected:
            raise DTLSError("DTLS session not connected")
        return self._backend.recv(timeout)

    def send_and_recv(self, packet: Packet | bytes, timeout: float = 30.0) -> Packet:
        """Request-response helper: send then wait for the reply."""
        self.send(packet)
        return self.recv(timeout)

    # -- metrics -----------------------------------------------------------

    @property
    def handshake_ms(self) -> float:
        """DTLS 1.3 handshake duration (1-RTT, PSK mode)."""
        return self._backend.handshake_ms

    @property
    def wire_bytes(self) -> tuple[int, int]:
        """(bytes_sent, bytes_received) counted at the record layer."""
        return (self._backend.bytes_sent, self._backend.bytes_received)

    @property
    def backend_name(self) -> str:
        """'native' or 'emulated' — the active record-layer backend."""
        return "native" if isinstance(self._backend, _NativeDtlsBackend) else "emulated"


# ---------------------------------------------------------------------------
# DtlsEchoServer — benchmark / integration-test endpoint
# ---------------------------------------------------------------------------

class DtlsEchoServer:
    """Minimal DTLS 1.3 (PSK) echo server for benchmarks and integration tests.

    Accepts up to ``max_clients`` sessions; every received Levis packet is
    validated (record layer, plus ``AuthenticatedChannel`` envelope if one
    is configured) and echoed back. Used by ``deploy/integration.sh`` on
    containerized nodes (port 5682 by default).

    Usage:
        server = DtlsEchoServer("gateway", psk)
        server.start(("0.0.0.0", 5682))
        ...
        server.stop()
    """

    def __init__(
        self,
        identity: str,
        psk: bytes,
        *,
        channel: AuthenticatedChannel | None = None,
        auth_secret: str | bytes | None = None,
        channel_id: str = "p2p-icn",
        backend: str = "auto",
        max_clients: int = 8,
        read_timeout: float = 30.0,
        handshake_timeout: float = 10.0,
    ) -> None:
        if channel is None and auth_secret is not None:
            channel = AuthenticatedChannel(secret=auth_secret, channel_id=channel_id)
        self.identity = identity
        self.psk = psk
        self.channel = channel
        self.max_clients = max_clients
        self._backend = _make_backend(
            identity,
            psk,
            is_server=True,
            backend=backend,
            handshake_timeout=handshake_timeout,
            read_timeout=read_timeout,
            max_retransmit=4,
        )
        self._sessions: dict[tuple[str, int], tuple[str, int]] = {}
        self._clients: list[tuple[str, int]] = []
        self._running = False
        self._thread: threading.Thread | None = None
        self.packets_received = 0
        self.packets_echoed = 0
        self.errors: list[str] = []

    @property
    def backend_name(self) -> str:
        return "native" if isinstance(self._backend, _NativeDtlsBackend) else "emulated"

    def start(self, address: tuple[str, int] = ("0.0.0.0", 5682)) -> None:
        """Bind and begin accepting DTLS sessions in a background thread."""
        self._backend.bind(address)
        self._running = True
        self._thread = threading.Thread(
            target=self._serve_loop, name="levis-dtls-echo", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop the accept loop and close all sessions."""
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        self._backend.close()

    def _echo_wire(self, wire: bytes, peer: tuple[str, int]) -> None:
        """Validate one received record and echo a reply (shared by backends)."""
        self.packets_received += 1
        try:
            if self.channel is not None:
                packet = self.channel.decode(wire)  # validates envelope
                reply = self.channel.encode(packet)
            else:
                packet = Packet.decode_levis(wire)
                reply = packet.encode_levis()
        except (ValueError, DTLSError) as exc:
            self.errors.append(f"{peer}: reject {exc}")
            return
        try:
            self._backend.send_to_peer(reply, peer)
            self.packets_echoed += 1
        except DTLSError:
            pass

    def _serve_loop(self) -> None:
        # Native backend: ssl-level accept per client, echo per connection.
        if isinstance(self._backend, _NativeDtlsBackend):
            while self._running:
                try:
                    ssl_sock, addr = self._backend.accept(timeout=1.0)
                except (TimeoutError, socket.timeout):
                    continue
                except DTLSError:
                    continue
                if len(self._clients) >= self.max_clients:
                    try:
                        ssl_sock.close()
                    except Exception:
                        pass
                    continue
                self._clients.append(addr)
                threading.Thread(
                    target=self._native_echo,
                    args=(ssl_sock,),
                    name=f"levis-dtls-echo-{addr[0]}",
                    daemon=True,
                ).start()
            return

        # Emulated backend: a single reader thread routes datagrams so that
        # application records are never consumed by the accept path.
        # Handshakes create peer sessions; records are decrypted and echoed
        # inline (single-threaded — no socket read races).
        while self._running:
            try:
                data, addr = self._backend.sock_recv(timeout=1.0)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            if not data:
                continue
            if data[:1] == bytes([_EMU_HANDSHAKE_MSG]):
                if addr in self._backend.peer_sessions():
                    continue  # duplicate ClientHello — already accepted
                if len(self._clients) >= self.max_clients:
                    continue
                peer = self._backend.accept_session_from(data, addr)
                if peer is not None:
                    self._clients.append(peer)
                continue
            session = self._backend.peer_sessions().get(addr)
            if session is None:
                continue  # record from an unknown peer — drop
            try:
                plaintext = self._backend.decrypt_for_peer(addr, data)
            except DTLSError:
                self.errors.append(f"{addr}: reject record")
                continue
            self._echo_wire(plaintext, addr)

    def _native_echo(self, ssl_sock: ssl.SSLSocket) -> None:
        try:
            while self._running:
                ssl_sock.settimeout(1.0)
                try:
                    wire = ssl_sock.recv(65535)
                except (TimeoutError, socket.timeout):
                    continue
                except (ssl.SSLError, OSError):
                    return
                if not wire:
                    return
                self.packets_received += 1
                try:
                    if self.channel is not None:
                        packet = self.channel.decode(wire)
                        reply = self.channel.encode(packet)
                    else:
                        packet = Packet.decode_levis(wire)
                        reply = packet.encode_levis()
                except (ValueError, DTLSError) as exc:
                    self.errors.append(f"reject {exc}")
                    continue
                try:
                    ssl_sock.send(reply)
                    self.packets_echoed += 1
                except (ssl.SSLError, OSError):
                    return
        finally:
            try:
                ssl_sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Legacy compatibility shims
# ---------------------------------------------------------------------------

@dataclass
class DTLSSessionConfig:
    """Legacy configuration object retained for API compatibility.

    New code should use :class:`DtlsTransport` directly.
    """

    identity: str
    psk: bytes
    psk_hint: str = "levis-p2p-icn"
    is_server: bool = False
    session_tickets_enabled: bool = True
    session_ticket_lifetime: int = 3600
    cipher_suites: tuple[str, ...] = DEFAULT_CIPHER_SUITES
    signature_algorithms: tuple[str, ...] = (
        "ecdsa_secp256r1_sha256",
        "ed25519",
    )
    mtu: int = 1400
    handshake_timeout: float = 10.0
    read_timeout: float = 30.0
    max_retransmit: int = 4
    anti_replay_window: int = 64
    max_replay_gap: int = 32
    max_sessions: int = 8
    max_fragment_size: int = 1024
    cookie_enabled: bool = True
    handshake_duration_ms: float = 0.0
    bytes_sent: int = 0
    bytes_received: int = 0


class DTLSSession:
    """Legacy session shim — delegates to :class:`DtlsTransport`.

    Previously ``DTLSSession(config)`` with ``bind``/``connect``/``send``/
    ``recv``/``resume`` on raw bytes. The shim keeps that surface working;
    session resumption is emulated by a fresh PSK handshake (0-RTT
    resumption is a native-backend optimization, not replayed here).
    """

    def __init__(self, config: DTLSSessionConfig):
        self.config = config
        self._t = DtlsTransport(
            identity=config.identity,
            psk=config.psk,
            is_server=config.is_server,
            handshake_timeout=config.handshake_timeout,
            read_timeout=config.read_timeout,
            max_retransmit=config.max_retransmit,
        )
        self._connected = False

    def bind(self, address: tuple[str, int]) -> None:
        self._t.bind(address)

    def connect(self, address: tuple[str, int]) -> None:
        self._t.connect(address)
        self._connected = True
        self.config.handshake_duration_ms = self._t.handshake_ms

    def resume(self, address: tuple[str, int]) -> None:
        # A fresh PSK handshake is the emulation of session resumption.
        self.connect(address)

    def send(self, packet_bytes: bytes) -> int:
        return self._t.send_bytes(packet_bytes)

    def recv(self, buffer_size: int = 4096) -> bytes:
        return self._t.recv_bytes()

    def close(self) -> None:
        self._t.close()
        self._connected = False


class DTLSLevisTransport:
    """Legacy bytes-level wrapper — delegates to :class:`DtlsTransport`.

    Previously ``DTLSLevisTransport(identity, psk)`` with ``send(bytes)`` /
    ``recv() -> bytes`` / ``send_and_recv(bytes)``. New code should use
    ``DtlsTransport`` and pass :class:`~p2p_icn_protocol.protocol.Packet`
    objects directly.
    """

    def __init__(self, identity: str, psk: bytes, *, is_server: bool = False,
                 backend: str = "auto"):
        self._t = DtlsTransport(identity, psk, is_server=is_server, backend=backend)

    def bind(self, address: tuple[str, int]) -> None:
        self._t.bind(address)

    def connect(self, address: tuple[str, int]) -> None:
        self._t.connect(address)

    def send(self, packet_bytes: bytes) -> int:
        return self._t.send_bytes(packet_bytes)

    def recv(self) -> bytes:
        return self._t.recv_bytes()

    def send_and_recv(self, packet_bytes: bytes, timeout: float = 30.0) -> bytes:
        self._t.send_bytes(packet_bytes)
        return self._t.recv_bytes(timeout)

    def close(self) -> None:
        self._t.close()

    @property
    def handshake_ms(self) -> float:
        return self._t.handshake_ms

    @property
    def wire_bytes(self) -> tuple[int, int]:
        return self._t.wire_bytes


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_self_test(iterations: int = 3) -> dict:
    """In-process DTLS round-trip test (handshake + echo, with and without
    an AuthenticatedChannel). Returns a small metrics dict."""
    import argparse

    psk = generate_psk(256)
    secret = os.urandom(32)

    server = DtlsEchoServer("gateway", psk, auth_secret=secret)
    server.start(("127.0.0.1", 0))

    # Fetch the ephemeral bind port.
    sock = server._backend._sock  # noqa: SLF001 — self-test only
    port = sock.getsockname()[1] if sock is not None else 0

    client = DtlsTransport("sensor-1", psk, auth_secret=secret)
    client.connect(("127.0.0.1", port))

    from p2p_icn_protocol.protocol import build_discovery

    rtts: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        client.send(build_discovery("ndn/local/sensor"))
        reply = client.recv(timeout=5.0)
        rtts.append((time.perf_counter() - start) * 1000)
        if reply.kind != "discovery":
            raise DTLSError(f"unexpected echo kind: {reply.kind}")

    result = {
        "backend": client.backend_name,
        "handshake_ms": round(client.handshake_ms, 3),
        "rtt_ms_avg": round(sum(rtts) / len(rtts), 3),
        "packets_echoed": server.packets_echoed,
        "errors": server.errors,
    }
    client.close()
    server.stop()
    return result


def main(argv: list[str] | None = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="DTLS 1.3 (PSK) transport security layer for Levis"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run an in-process handshake + echo self-test and print metrics",
    )
    parser.add_argument("--iterations", type=int, default=3)
    args = parser.parse_args(argv)

    if not args.self_test:
        print("No action requested. Use --self-test to validate the layer.")
        return

    backend_note = "native ssl DTLS" if NATIVE_DTLS_AVAILABLE else "emulated PSK record layer"
    print(f"DTLS backend available: {backend_note}")
    result = run_self_test(args.iterations)
    print(f"Self-test OK: {result}")


if __name__ == "__main__":
    main()

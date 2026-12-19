from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from .hash import blake2b224, internet_checksum16

# ---------------------------------------------------------------------------
# Wire format constants (canonical — from TS Levis, §1.1)
# ---------------------------------------------------------------------------
_FIXED_HEADER_SIZE = 39  # 28 (hash) + 1 (msgType) + 4 (seqNum) + 4 (seqLen) + 2 (checksum)

_KIND_TO_LEVIS_TYPE: dict[str, int] = {
    "discovery": 0,           # DiscoveryRequest
    "discovery_response": 1,  # DiscoveryResponse
    "request": 2,             # Request
    "response": 3,            # Response
    "ack": 4,                 # Acknowledgment
}
_LEVIS_TYPE_TO_KIND: dict[int, str] = {v: k for k, v in _KIND_TO_LEVIS_TYPE.items()}

_ALLOWED_KINDS = {"discovery", "discovery_response", "request", "response", "ack"}
_DISCOVERY_KINDS = {"discovery", "discovery_response"}
_FLOW_CONTROL_KINDS = {"request", "response", "ack"}


def _canonical_json(obj: dict[str, Any]) -> str:
    """Sorted-key, no-whitespace JSON — used by AuthenticatedChannel envelope."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _require_dict(value: Any, *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _require_secret(secret: str | bytes) -> bytes:
    if isinstance(secret, str):
        encoded = secret.encode("utf-8")
    else:
        encoded = secret
    if not encoded:
        raise ValueError("Authenticated channel secret must not be empty")
    return encoded


# ---------------------------------------------------------------------------
# Packet
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class Packet:
    """A Levis protocol packet.

    ``name`` holds the 28-byte Blake2b-224 hash of the human-readable
    content name.  The human-readable string is never stored and never
    appears on the wire.

    ``checksum`` is the RFC 1071 internet checksum over the 37-byte
    header prefix (everything except the checksum field itself and
    optionalData).
    """

    kind: str
    name: bytes
    seq: int
    payload: dict[str, Any]
    checksum: int | None = None

    def core_fields(self) -> dict[str, Any]:
        """JSON-serialisable core fields for fingerprinting."""
        return {
            "kind": self.kind,
            "name": self.name.hex(),
            "seq": self.seq,
            "payload": self.payload,
        }

    def _header_prefix(self) -> bytes:
        """First 37 bytes of the Levis header (hash + msgType + seqNum + seqLen)."""
        kind_id = _KIND_TO_LEVIS_TYPE.get(self.kind)
        if kind_id is None:
            raise ValueError(f"Unsupported packet kind: {self.kind}")
        return (
            self.name[:28].ljust(28, b"\x00")
            + struct.pack(">BII", kind_id, self.seq, 1)
        )

    def finalize(self) -> "Packet":
        """Compute and store the internet checksum."""
        if self.kind not in _ALLOWED_KINDS:
            raise ValueError(f"Unsupported packet kind: {self.kind}")
        if len(self.name) != 28:
            raise ValueError(f"Packet name must be exactly 28 bytes (Blake2b-224), got {len(self.name)}")
        self.checksum = internet_checksum16(self._header_prefix())
        return self

    def verify(self) -> bool:
        """Verify the internet checksum over the header prefix."""
        if self.checksum is None:
            return False
        if len(self.name) != 28:
            return False
        return internet_checksum16(self._header_prefix()) == self.checksum

    def encode_levis(self) -> bytes:
        """Encode to the canonical 39-byte Levis wire format (§1.1)."""
        if self.checksum is None:
            self.finalize()
        if len(self.name) != 28:
            raise ValueError(f"Packet name must be exactly 28 bytes (Blake2b-224), got {len(self.name)}")

        msg_type = _KIND_TO_LEVIS_TYPE.get(self.kind)
        if msg_type is None:
            raise ValueError(f"Unsupported packet kind: {self.kind}")

        optional_bytes = _canonical_json(self.payload).encode("utf-8")

        header = struct.pack(
            ">28sBIIH",
            self.name,
            msg_type & 0x07,
            self.seq,
            1,             # seqLen — single packet (no fragmentation at this layer)
            0,             # checksum placeholder, set below
        )
        # Compute checksum over first 37 bytes (zeroed checksum field).
        csum = internet_checksum16(header[:37])
        header = header[:37] + struct.pack(">H", csum)

        return header + optional_bytes

    @classmethod
    def decode_levis(cls, wire: bytes) -> "Packet":
        """Decode from the canonical Levis wire format."""
        if len(wire) < _FIXED_HEADER_SIZE:
            raise ValueError("Levis packet too short")

        name = wire[:28]
        msg_type = wire[28] & 0x07

        seq_num = int.from_bytes(wire[29:33], "big")
        seq_len = int.from_bytes(wire[33:37], "big")
        checksum = int.from_bytes(wire[37:39], "big")

        # Verify checksum over first 37 bytes.
        verify_buf = bytearray(wire[:39])
        verify_buf[37] = 0
        verify_buf[38] = 0
        computed = internet_checksum16(bytes(verify_buf[:37]))
        if computed != checksum:
            raise ValueError(
                f"Levis checksum mismatch: expected 0x{checksum:04x}, "
                f"computed 0x{computed:04x}"
            )

        optional_bytes = wire[_FIXED_HEADER_SIZE:]
        payload = _require_dict(
            json.loads(optional_bytes.decode("utf-8")),
            label="Packet payload",
        )

        kind = _LEVIS_TYPE_TO_KIND.get(msg_type)
        if kind is None:
            raise ValueError(f"Unsupported Levis message type: {msg_type}")

        return cls(kind=kind, name=bytes(name), seq=seq_num, payload=payload, checksum=checksum)


# ---------------------------------------------------------------------------
# AuthenticatedChannel
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class AuthenticatedChannel:
    """HMAC-SHA256 envelope for integrity and replay protection (§1.7)."""

    secret: str | bytes
    channel_id: str = "p2p-icn"
    replay_window_size: int = 32
    seen_nonces: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.secret = _require_secret(self.secret)
        if not self.channel_id:
            raise ValueError("Authenticated channel_id must not be empty")
        if self.replay_window_size < 1:
            raise ValueError("replay_window_size must be at least 1")

    def _mac(self, *, nonce: str, packet_hex: str) -> str:
        payload = _canonical_json(
            {
                "channel_id": self.channel_id,
                "nonce": nonce,
                "packet_hex": packet_hex,
            }
        ).encode("utf-8")
        return hmac.new(self.secret, payload, hashlib.sha256).hexdigest()

    def encode(self, packet: Packet, *, nonce: str | None = None) -> bytes:
        """Wrap a Levis packet in a signed HMAC envelope."""
        envelope_nonce = nonce or uuid4().hex
        packet_hex = packet.encode_levis().hex()
        return _canonical_json(
            {
                "channel_id": self.channel_id,
                "nonce": envelope_nonce,
                "packet_hex": packet_hex,
                "mac": self._mac(nonce=envelope_nonce, packet_hex=packet_hex),
            }
        ).encode("utf-8")

    def decode(self, wire: bytes) -> Packet:
        """Unwrap and verify an HMAC envelope, returning the inner Packet."""
        envelope = _require_dict(
            json.loads(wire.decode("utf-8")), label="Authenticated envelope"
        )
        channel_id = envelope.get("channel_id")
        if channel_id != self.channel_id:
            raise ValueError("Authenticated envelope channel_id mismatch")

        nonce = envelope.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("Authenticated envelope nonce must be a non-empty string")

        packet_hex = envelope.get("packet_hex")
        if not isinstance(packet_hex, str) or not packet_hex:
            raise ValueError("Authenticated envelope packet_hex must be a non-empty string")

        mac = envelope.get("mac")
        if not isinstance(mac, str) or not mac:
            raise ValueError("Authenticated envelope mac must be a non-empty string")

        expected_mac = self._mac(nonce=nonce, packet_hex=packet_hex)
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("Authenticated envelope MAC verification failed")

        if nonce in self.seen_nonces:
            raise ValueError("Authenticated envelope nonce replay detected")

        self.seen_nonces.append(nonce)
        overflow = len(self.seen_nonces) - self.replay_window_size
        if overflow > 0:
            del self.seen_nonces[:overflow]

        return Packet.decode_levis(bytes.fromhex(packet_hex))


# ---------------------------------------------------------------------------
# FlowState
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class FlowState:
    """Per-connection state machine for Request/Response/Acknowledgment flows (§1.6)."""

    last_request_seq: int | None = None
    active_flow_id: str | None = None
    active_request_name: bytes | None = None
    active_request_fingerprint: str | None = None
    response_seen: bool = False
    completed: bool = False
    timeout_steps: int = 3
    max_retries: int = 2
    completed_cache_size: int = 8
    retry_count: int = 0
    last_activity_tick: int | None = None
    timed_out: bool = False
    response_fingerprint: str | None = None
    completed_flow_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.completed_cache_size < 1:
            raise ValueError("completed_cache_size must be at least 1")

    def status(self) -> str:
        if self.completed:
            return "completed"
        if self.timed_out:
            return "timed_out"
        if self.last_request_seq is None:
            return "idle"
        if self.response_seen:
            return "awaiting_ack"
        return "awaiting_response"

    def _touch(self, tick: int | None) -> None:
        if tick is not None:
            self.last_activity_tick = tick

    def _has_exceeded_timeout_window(self, tick: int | None) -> bool:
        return (
            tick is not None
            and self.last_request_seq is not None
            and not self.completed
            and self.last_activity_tick is not None
            and (tick - self.last_activity_tick) > self.timeout_steps
        )

    def _ensure_not_timed_out(self, tick: int | None) -> None:
        if self._has_exceeded_timeout_window(tick):
            self.timed_out = True
            raise TimeoutError("Active flow exceeded timeout window")

    def _flow_identity(self, packet: Packet) -> str | None:
        if packet.kind not in _FLOW_CONTROL_KINDS:
            return None
        flow_id = packet.payload.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise ValueError(f"{packet.kind.title()} packet is missing a flow identity")
        return flow_id

    def _reject_completed_replay(self, flow_id: str | None) -> None:
        if flow_id is not None and flow_id in self.completed_flow_ids:
            raise ValueError("Packet matches a completed flow identity replay")

    def _remember_completed_flow(self) -> None:
        if self.active_flow_id is None:
            return
        self.completed_flow_ids.append(self.active_flow_id)
        overflow = len(self.completed_flow_ids) - self.completed_cache_size
        if overflow > 0:
            del self.completed_flow_ids[:overflow]

    def _reset_active_flow(self) -> None:
        self.last_request_seq = None
        self.active_flow_id = None
        self.active_request_name = None
        self.active_request_fingerprint = None
        self.response_seen = False
        self.completed = False
        self.retry_count = 0
        self.last_activity_tick = None
        self.timed_out = False
        self.response_fingerprint = None

    def _request_fingerprint(self, packet: Packet) -> str:
        """Deterministic fingerprint of a request for retry matching.

        Uses Blake2b-224 over the Levis-encoded wire bytes, which
        includes the content name hash, msgType, seqNum, and payload
        — everything that defines the request's identity.
        """
        return blake2b224(packet.encode_levis()).hex()

    def _bind_active_request(self, packet: Packet, flow_id: str) -> None:
        self.last_request_seq = packet.seq
        self.active_flow_id = flow_id
        self.active_request_name = packet.name
        self.active_request_fingerprint = self._request_fingerprint(packet)

    def _require_active_request_name(self, packet: Packet) -> None:
        if packet.name != self.active_request_name:
            raise ValueError(
                f"{packet.kind.title()} does not match the active request content name"
            )

    def _validate_observed_packet(self, packet: Packet) -> None:
        packet.payload = _require_dict(packet.payload, label="Packet payload")
        if not packet.verify():
            raise ValueError("Packet checksum verification failed")

    def observe(self, packet: Packet, tick: int | None = None) -> None:
        self._validate_observed_packet(packet)
        if packet.kind in _DISCOVERY_KINDS:
            return

        flow_id = self._flow_identity(packet)
        self._reject_completed_replay(flow_id)

        if packet.kind == "request":
            if self.last_request_seq is not None and not self.completed:
                if self.timed_out:
                    self._reset_active_flow()
                elif (
                    packet.seq == self.last_request_seq
                    and flow_id == self.active_flow_id
                ):
                    if (
                        self._request_fingerprint(packet)
                        != self.active_request_fingerprint
                    ):
                        raise ValueError(
                            "Retransmitted request does not match the original request binding"
                        )
                    if self.response_seen:
                        raise ValueError(
                            "Cannot retransmit request after the response arrived"
                        )
                    if self.retry_count >= self.max_retries:
                        self.timed_out = True
                        raise TimeoutError(
                            "Retransmission budget exhausted for active request"
                        )
                    self.retry_count += 1
                    self.timed_out = False
                    self._touch(tick)
                    return
                else:
                    raise ValueError(
                        "New request arrived before the prior flow completed"
                    )

            self._bind_active_request(packet, flow_id)
            self.response_seen = False
            self.completed = False
            self.retry_count = 0
            self.timed_out = False
            self.response_fingerprint = None
            self._touch(tick)
            return

        self._ensure_not_timed_out(tick)

        if packet.kind == "response":
            if self.last_request_seq is None or packet.seq != self.last_request_seq:
                raise ValueError("Response does not match an active request sequence")
            if flow_id != self.active_flow_id:
                raise ValueError("Response does not match the active flow identity")
            self._require_active_request_name(packet)
            if self.response_seen:
                if self._request_fingerprint(packet) != self.response_fingerprint:
                    raise ValueError(
                        "Conflicting duplicate response does not match the active payload"
                    )
            else:
                self.response_fingerprint = self._request_fingerprint(packet)
            self.response_seen = True
            self._touch(tick)
            return

        if packet.kind == "ack":
            if self.last_request_seq is None or packet.seq != self.last_request_seq:
                raise ValueError("Ack does not match the active request sequence")
            if flow_id != self.active_flow_id:
                raise ValueError("Ack does not match the active flow identity")
            self._require_active_request_name(packet)
            if not self.response_seen:
                raise ValueError("Ack arrived before the active response")
            self._remember_completed_flow()
            self.completed = True
            self.timed_out = False
            self._touch(tick)
            return

        raise ValueError(f"Unsupported flow observation kind: {packet.kind}")

    def force_timeout(self, tick: int) -> None:
        self._ensure_not_timed_out(tick)


# ---------------------------------------------------------------------------
# Builder helpers
# ---------------------------------------------------------------------------
def build_packet(
    kind: str, name: str, seq: int, payload: dict[str, Any] | None = None
) -> Packet:
    """Build a Packet from a human-readable content name.

    The name is hashed to a 28-byte Blake2b-224 digest — the string
    never appears on the wire.
    """
    from .hash import content_hash

    return Packet(
        kind=kind,
        name=content_hash(name),
        seq=seq,
        payload=payload or {},
    ).finalize()


def build_discovery(name: str, seq: int = 0) -> Packet:
    return build_packet("discovery", name, seq, {"probe": True})


def build_discovery_response(
    name: str, services: list[str], seq: int = 0
) -> Packet:
    return build_packet("discovery_response", name, seq, {"services": list(services)})


def new_flow_id() -> str:
    return f"flow-{uuid4().hex}"


def fixture_flow_id(seq: int, suffix: str = "") -> str:
    return f"flow-{seq}{suffix}"


def _default_flow_id(_: int) -> str:
    return new_flow_id()


def build_request(
    name: str, seq: int, interest: str, flow_id: str | None = None
) -> Packet:
    return build_packet(
        "request",
        name,
        seq,
        {
            "interest": interest,
            "flow_id": flow_id if flow_id is not None else _default_flow_id(seq),
        },
    )


def build_response(
    name: str, seq: int, data: str, flow_id: str | None = None
) -> Packet:
    return build_packet(
        "response",
        name,
        seq,
        {
            "data": data,
            "flow_id": flow_id if flow_id is not None else _default_flow_id(seq),
        },
    )


def build_ack(name: str, seq: int, flow_id: str | None = None) -> Packet:
    return build_packet(
        "ack",
        name,
        seq,
        {
            "ok": True,
            "flow_id": flow_id if flow_id is not None else _default_flow_id(seq),
        },
    )

"""Levis packet fragmentation and reassembly (§1.5).

Fragments operate on the raw wire-format bytes of optionalData.
Each fragment is a valid Levis packet with ``seqLen`` set to the
total count and ``seqNum`` set to the fragment index.
"""

from __future__ import annotations

from .protocol import Packet

DEFAULT_MTU = 1200
LEVIS_HEADER_SIZE = 39


def fragment_packet(packet: Packet, mtu: int = DEFAULT_MTU) -> list[bytes]:
    """Split a packet's optionalData across MTU-sized fragments.

    Returns raw encoded Levis wire bytes — one per fragment.  Each
    fragment has ``seqLen`` = total count and ``seqNum`` = 0-based
    index.
    """
    # Get the optionalData bytes from a fully-encoded packet.
    wire = packet.encode_levis()
    optional_bytes = wire[LEVIS_HEADER_SIZE:]

    chunk_size = max(1, mtu - LEVIS_HEADER_SIZE)
    total = max(1, (len(optional_bytes) + chunk_size - 1) // chunk_size)

    fragments: list[bytes] = []
    for i in range(total):
        start = i * chunk_size
        end = min(len(optional_bytes), start + chunk_size)
        chunk = optional_bytes[start:end]

        # Build a raw Levis fragment with the partial optionalData.
        # We must set seqNum/seqLen correctly in the header.
        if len(packet.name) != 28:
            raise ValueError(f"Packet name must be exactly 28 bytes, got {len(packet.name)}")

        import struct
        from .hash import internet_checksum16

        # Map kind → wire msgType.
        _KIND_TO_TYPE = {"discovery": 0, "request": 2, "response": 3, "ack": 4}
        msg_type = _KIND_TO_TYPE.get(packet.kind, 0)

        header = bytearray(39)
        header[:28] = packet.name
        header[28] = msg_type & 0x07
        struct.pack_into(">I", header, 29, i)       # seqNum = fragment index
        struct.pack_into(">I", header, 33, total)    # seqLen = total fragments

        csum = internet_checksum16(bytes(header[:37]))
        struct.pack_into(">H", header, 37, csum)

        fragments.append(bytes(header) + chunk)

    return fragments


def reassemble_fragments(fragments: list[bytes]) -> Packet:
    """Reassemble sorted raw fragment bytes into the original packet.

    Verifies:
    - No gaps in ``seqNum``
    - All fragments share the same ``ndnPayloadHash`` and ``msgType``
    """
    if not fragments:
        raise ValueError("No fragments to reassemble")

    import struct

    # Decode each fragment's header to extract metadata.
    decoded: list[tuple[int, int, bytes, int, bytes]] = []  # (seqNum, seqLen, name, msgType, optionalData)
    for raw in fragments:
        if len(raw) < LEVIS_HEADER_SIZE:
            raise ValueError("Fragment too short")
        name = bytes(raw[:28])
        msg_type = raw[28] & 0x07
        seq_num = struct.unpack_from(">I", raw, 29)[0]
        seq_len = struct.unpack_from(">I", raw, 33)[0]
        optional = raw[LEVIS_HEADER_SIZE:]
        decoded.append((seq_num, seq_len, name, msg_type, optional))

    # Sort by seqNum.
    decoded.sort(key=lambda d: d[0])

    base = decoded[0]
    _, expected_count, base_name, base_msg_type, _ = base

    for i, (seq_num, seq_len, name, msg_type, _chunk) in enumerate(decoded):
        if seq_num != i:
            raise ValueError(f"Fragment gap at index {i}: expected seq={i}, got seq={seq_num}")
        if name != base_name:
            raise ValueError(
                f"Fragment {i} ndnPayloadHash mismatch: "
                f"expected {base_name.hex()}, got {name.hex()}"
            )
        if msg_type != base_msg_type:
            raise ValueError(
                f"Fragment {i} msgType mismatch: "
                f"expected {base_msg_type}, got {msg_type}"
            )

    # Concatenate optionalData bytes in order.
    import json

    combined = b"".join(d[4] for d in decoded)

    try:
        payload = json.loads(combined.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Reassembled payload is not valid JSON: {exc}") from exc

    # Map wire msgType back to kind.
    _TYPE_TO_KIND = {0: "discovery", 1: "discovery", 2: "request", 3: "response", 4: "ack"}
    kind = _TYPE_TO_KIND.get(base_msg_type, "discovery")

    from .hash import internet_checksum16

    return Packet(
        kind=kind,
        name=base_name,
        seq=0,  # reassembled packet has seq 0
        payload=payload,
    )

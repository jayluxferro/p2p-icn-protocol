from __future__ import annotations

import json
from pathlib import Path

import pytest

from p2p_icn_protocol import (
    AuthenticatedChannel,
    FlowState,
    Packet,
    build_ack,
    build_benchmark_samples,
    build_discovery,
    build_request,
    build_response,
    build_stress_bundle,
    build_transport_benchmark_bundle,
    fixture_flow_id,
    new_flow_id,
    resilience,
    reassemble_fragments,
    fragment_packet,
    run_matrix,
    run_stress_matrix,
    run_transport_benchmark,
    save_figure_pack,
    save_matrix,
    save_stress_bundle,
    save_transport_benchmark,
    save_transport_benchmark_bundle,
    transport,
)
from p2p_icn_protocol import manuscript


# ---------------------------------------------------------------------------
# Packet wire format
# ---------------------------------------------------------------------------
def test_packet_round_trip_and_checksum_verification() -> None:
    packet = build_request("ndn/local/sensor", seq=7, interest="telemetry/latest")
    restored = Packet.decode_levis(packet.encode_levis())
    assert restored.kind == "request"
    assert restored.payload["interest"] == "telemetry/latest"
    assert restored.verify() is True


def test_tampered_packet_is_rejected() -> None:
    packet = build_response("ndn/local/sensor", seq=2, data="temperature=21.9")
    encoded = bytearray(packet.encode_levis())
    # Flip a bit in the header (seqNum byte) — checksum covers first 37 bytes.
    encoded[30] ^= 0x01
    with pytest.raises(ValueError, match="checksum"):
        Packet.decode_levis(bytes(encoded))


def test_decode_rejects_json_packet_with_non_mapping_payload() -> None:
    """Levis packets must have JSON object payloads."""
    from p2p_icn_protocol.hash import content_hash

    malformed = Packet(
        kind="request",
        name=content_hash("ndn/local/sensor"),
        seq=22,
        payload=["telemetry/latest"],  # type: ignore — deliberately wrong
    ).finalize()

    with pytest.raises(ValueError, match="payload"):
        Packet.decode_levis(malformed.encode_levis())


def test_decode_rejects_unsupported_json_packet_kind() -> None:
    """Invalid msgType values on the wire are rejected."""
    from p2p_icn_protocol.hash import content_hash, internet_checksum16
    import struct

    name = content_hash("ndn/local/sensor")
    payload_json = json.dumps(
        {"interest": "telemetry/latest"}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    # Manually craft a packet with msgType=7 (invalid).
    header = bytearray(39)
    header[:28] = name
    header[28] = 0x07  # invalid msgType
    struct.pack_into(">I", header, 29, 24)
    struct.pack_into(">I", header, 33, 1)
    csum = internet_checksum16(bytes(header[:37]))
    struct.pack_into(">H", header, 37, csum)

    wire = bytes(header) + payload_json

    with pytest.raises(ValueError, match="Unsupported Levis message type"):
        Packet.decode_levis(wire)


def test_binary_packet_round_trip_and_checksum_verification() -> None:
    """Levis binary encoding round-trips correctly."""
    flow_id = fixture_flow_id(12)
    packet = build_response(
        "ndn/local/sensor", seq=12, data="temperature=25.0", flow_id=flow_id
    )
    restored = Packet.decode_levis(packet.encode_levis())
    assert restored.kind == "response"
    assert restored.seq == 12
    assert restored.payload == {"data": "temperature=25.0", "flow_id": flow_id}
    assert restored.verify() is True


def test_tampered_binary_packet_is_rejected() -> None:
    """Flipping a bit in the header is caught by checksum."""
    packet = build_request("ndn/local/sensor", seq=15, interest="telemetry/latest")
    encoded = bytearray(packet.encode_levis())
    encoded[0] ^= 0x01  # flip a bit in hash
    with pytest.raises(ValueError, match="checksum"):
        Packet.decode_levis(bytes(encoded))


def test_decode_rejects_binary_packet_with_non_mapping_payload() -> None:
    from p2p_icn_protocol.hash import content_hash

    malformed = Packet(
        kind="response",
        name=content_hash("ndn/local/sensor"),
        seq=23,
        payload=["temperature=25.0"],  # type: ignore — deliberately wrong
    ).finalize()

    with pytest.raises(ValueError, match="payload"):
        Packet.decode_levis(malformed.encode_levis())


def test_binary_packet_rejects_short_packet() -> None:
    """Packets shorter than 39 bytes are rejected."""
    with pytest.raises(ValueError, match="too short"):
        Packet.decode_levis(b"short")


def test_decode_levis_auto_detects_kind_from_msg_type() -> None:
    """Levis decoding maps msgType to kind correctly."""
    flow_id = fixture_flow_id(17)

    request = build_request(
        "ndn/local/sensor", seq=17, interest="telemetry/latest", flow_id=flow_id
    )
    response = build_response(
        "ndn/local/sensor", seq=17, data="temperature=25.0", flow_id=flow_id
    )

    req_restored = Packet.decode_levis(request.encode_levis())
    resp_restored = Packet.decode_levis(response.encode_levis())

    assert req_restored.payload == {"interest": "telemetry/latest", "flow_id": flow_id}
    assert resp_restored.payload == {"data": "temperature=25.0", "flow_id": flow_id}


def test_decode_levis_supports_mixed_encoding_fixture() -> None:
    """All packet types round-trip through Levis encoding."""
    flow = FlowState()
    flow_id = fixture_flow_id(18)
    wires = [
        build_request(
            "ndn/local/sensor", seq=18, interest="telemetry/latest", flow_id=flow_id
        ).encode_levis(),
        build_response(
            "ndn/local/sensor", seq=18, data="temperature=25.0", flow_id=flow_id
        ).encode_levis(),
        build_ack("ndn/local/sensor", seq=18, flow_id=flow_id).encode_levis(),
    ]

    for tick, wire in enumerate(wires, start=1):
        flow.observe(Packet.decode_levis(wire), tick=tick)

    assert flow.completed is True
    assert flow.status() == "completed"


def test_encode_levis_rejects_invalid_packet_kind() -> None:
    from p2p_icn_protocol.hash import content_hash

    packet = Packet(
        kind="invalid",
        name=content_hash("ndn/local/sensor"),
        seq=19,
        payload={"ok": True},
    )
    with pytest.raises(ValueError, match="Unsupported packet kind"):
        packet.encode_levis()


# ---------------------------------------------------------------------------
# AuthenticatedChannel
# ---------------------------------------------------------------------------
def test_authenticated_channel_round_trip() -> None:
    packet = build_response(
        "ndn/local/sensor", seq=19, data="temperature=25.0", flow_id=fixture_flow_id(19)
    )
    channel = AuthenticatedChannel(secret="shared-demo-secret", channel_id="lan-a")

    wire = channel.encode(packet, nonce="nonce-19")
    assert channel.decode(wire).payload == packet.payload


def test_authenticated_channel_rejects_tampering_and_wrong_channel_identity() -> None:
    packet = build_request(
        "ndn/local/sensor",
        seq=20,
        interest="telemetry/latest",
        flow_id=fixture_flow_id(20),
    )
    channel = AuthenticatedChannel(secret="shared-demo-secret", channel_id="lan-a")
    wire = channel.encode(packet, nonce="nonce-20")

    tampered = json.loads(wire.decode("utf-8"))
    tampered["channel_id"] = "lan-b"

    with pytest.raises(ValueError, match="channel_id mismatch"):
        channel.decode(
            json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )

    tampered = json.loads(wire.decode("utf-8"))
    tampered["packet_hex"] = tampered["packet_hex"][:-2] + "00"

    with pytest.raises(ValueError, match="MAC verification failed"):
        channel.decode(
            json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )


def test_authenticated_channel_rejects_nonce_replay_and_bounds_cache() -> None:
    packet = build_ack("ndn/local/sensor", seq=21, flow_id=fixture_flow_id(21))
    channel = AuthenticatedChannel(secret="shared-demo-secret", replay_window_size=2)
    first = channel.encode(packet, nonce="nonce-a")
    second = channel.encode(packet, nonce="nonce-b")
    third = channel.encode(packet, nonce="nonce-c")

    channel.decode(first)
    channel.decode(second)

    with pytest.raises(ValueError, match="replay"):
        channel.decode(first)

    channel.decode(third)
    assert channel.seen_nonces == ["nonce-b", "nonce-c"]


def test_authenticated_channel_requires_non_empty_secret() -> None:
    with pytest.raises(ValueError, match="secret"):
        AuthenticatedChannel(secret="")


# ---------------------------------------------------------------------------
# FlowState
# ---------------------------------------------------------------------------
def test_flow_id_helpers_expose_safe_runtime_and_deterministic_fixture_paths() -> None:
    runtime_flow_id = new_flow_id()

    assert runtime_flow_id.startswith("flow-")
    assert runtime_flow_id != new_flow_id()
    assert fixture_flow_id(19) == "flow-19"


def test_packet_builders_default_to_fresh_runtime_safe_flow_ids() -> None:
    request = build_request("ndn/local/sensor", seq=20, interest="telemetry/latest")
    second_request = build_request(
        "ndn/local/sensor", seq=20, interest="telemetry/latest"
    )
    response = build_response("ndn/local/sensor", seq=20, data="temperature=25.0")
    ack = build_ack("ndn/local/sensor", seq=20)

    flow_ids = {
        request.payload["flow_id"],
        second_request.payload["flow_id"],
        response.payload["flow_id"],
        ack.payload["flow_id"],
    }

    assert len(flow_ids) == 4
    assert all(flow_id.startswith("flow-") for flow_id in flow_ids)
    assert fixture_flow_id(20) not in flow_ids


def test_runtime_generated_request_flow_id_can_drive_matching_response_and_ack() -> (
    None
):
    flow = FlowState()
    request = build_request("ndn/local/sensor", seq=21, interest="telemetry/latest")
    flow_id = request.payload["flow_id"]

    flow.observe(request)
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=21, data="temperature=25.0", flow_id=flow_id
        )
    )
    flow.observe(build_ack("ndn/local/sensor", seq=21, flow_id=flow_id))

    assert flow.completed is True
    assert flow.status() == "completed"


def test_flow_state_tracks_request_response_ack() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(3)
    flow.observe(build_discovery("ndn/local/sensor"))
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=3, interest="telemetry/latest", flow_id=flow_id
        )
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=3, data="temperature=25.0", flow_id=flow_id
        )
    )
    flow.observe(build_ack("ndn/local/sensor", seq=3, flow_id=flow_id))
    assert flow.completed is True
    assert flow.status() == "completed"


def test_flow_state_rejects_direct_packet_with_invalid_checksum() -> None:
    from p2p_icn_protocol.hash import content_hash

    flow = FlowState()
    packet = Packet(
        kind="discovery",
        name=content_hash("ndn/local/sensor"),
        seq=0,
        payload={"probe": True},
        checksum=0x0000,  # wrong checksum
    )

    with pytest.raises(ValueError, match="checksum"):
        flow.observe(packet)


def test_flow_state_rejects_direct_packet_with_non_mapping_payload() -> None:
    from p2p_icn_protocol.hash import content_hash

    flow = FlowState()
    packet = Packet(
        kind="request",
        name=content_hash("ndn/local/sensor"),
        seq=87,
        payload=["telemetry/latest"],  # type: ignore — deliberately wrong
    ).finalize()

    with pytest.raises(ValueError, match="payload"):
        flow.observe(packet)


def test_ack_for_wrong_sequence_fails() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(4)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=4, interest="telemetry/latest", flow_id=flow_id
        )
    )
    with pytest.raises(ValueError, match="Ack"):
        flow.observe(build_ack("ndn/local/sensor", seq=99, flow_id=flow_id))


def test_ack_before_response_is_rejected() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(8)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=8, interest="telemetry/latest", flow_id=flow_id
        )
    )
    with pytest.raises(ValueError, match="before the active response"):
        flow.observe(build_ack("ndn/local/sensor", seq=8, flow_id=flow_id))


def test_duplicate_request_retry_same_sequence_is_tolerated() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(9)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=9, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=9, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=5,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=9, data="temperature=25.0", flow_id=flow_id
        ),
        tick=6,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=9, flow_id=flow_id), tick=7)
    assert flow.completed is True
    assert flow.retry_count == 1


def test_duplicate_request_retry_rejects_mutated_name_or_interest() -> None:
    flow = FlowState()
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=89, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )

    with pytest.raises(ValueError, match="original request"):
        flow.observe(
            build_request(
                "ndn/local/other", seq=89, interest="telemetry/latest", flow_id="flow-a"
            ),
            tick=5,
        )

    with pytest.raises(ValueError, match="original request"):
        flow.observe(
            build_request(
                "ndn/local/sensor",
                seq=89,
                interest="telemetry/history",
                flow_id="flow-a",
            ),
            tick=5,
        )


def test_response_and_ack_require_matching_active_flow_identity() -> None:
    flow = FlowState()
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=90, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )

    with pytest.raises(ValueError, match="flow identity"):
        flow.observe(
            build_response(
                "ndn/local/sensor", seq=90, data="temperature=25.0", flow_id="flow-b"
            ),
            tick=2,
        )

    flow.observe(
        build_response(
            "ndn/local/sensor", seq=90, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=3,
    )

    with pytest.raises(ValueError, match="flow identity"):
        flow.observe(build_ack("ndn/local/sensor", seq=90, flow_id="flow-b"), tick=4)


def test_response_and_ack_require_matching_active_request_name() -> None:
    flow = FlowState()
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=901, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )

    with pytest.raises(ValueError, match="content name"):
        flow.observe(
            build_response(
                "ndn/local/other", seq=901, data="temperature=25.0", flow_id="flow-a"
            ),
            tick=2,
        )

    flow.observe(
        build_response(
            "ndn/local/sensor", seq=901, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=3,
    )

    with pytest.raises(ValueError, match="content name"):
        flow.observe(build_ack("ndn/local/other", seq=901, flow_id="flow-a"), tick=4)


def test_completed_flow_identity_cache_rejects_stale_replay_and_allows_seq_reuse() -> (
    None
):
    flow = FlowState(completed_cache_size=2)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=91, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=91, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=2,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=91, flow_id="flow-a"), tick=3)

    assert flow.completed_flow_ids == ["flow-a"]

    with pytest.raises(ValueError, match="completed flow identity"):
        flow.observe(
            build_response(
                "ndn/local/sensor", seq=91, data="temperature=25.0", flow_id="flow-a"
            ),
            tick=4,
        )

    flow.observe(
        build_request(
            "ndn/local/sensor", seq=91, interest="telemetry/latest", flow_id="flow-b"
        ),
        tick=5,
    )

    with pytest.raises(ValueError, match="completed flow identity"):
        flow.observe(
            build_response(
                "ndn/local/sensor", seq=91, data="temperature=25.0", flow_id="flow-a"
            ),
            tick=6,
        )

    flow.observe(
        build_response(
            "ndn/local/sensor", seq=91, data="temperature=26.0", flow_id="flow-b"
        ),
        tick=7,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=91, flow_id="flow-b"), tick=8)

    assert flow.completed is True
    assert flow.active_flow_id == "flow-b"
    assert flow.completed_flow_ids == ["flow-a", "flow-b"]


def test_completed_flow_identity_cache_is_bounded() -> None:
    flow = FlowState(completed_cache_size=1)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=92, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=92, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=2,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=92, flow_id="flow-a"), tick=3)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=93, interest="telemetry/latest", flow_id="flow-b"
        ),
        tick=4,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=93, data="temperature=25.0", flow_id="flow-b"
        ),
        tick=5,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=93, flow_id="flow-b"), tick=6)

    assert flow.completed_flow_ids == ["flow-b"]


def test_completed_flow_identity_cache_rejects_stale_ack_replay() -> None:
    flow = FlowState()
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=94, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=94, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=2,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=94, flow_id="flow-a"), tick=3)

    with pytest.raises(ValueError, match="completed flow identity"):
        flow.observe(build_ack("ndn/local/sensor", seq=94, flow_id="flow-a"), tick=4)


def test_missing_ack_eventually_times_out() -> None:
    flow = FlowState(timeout_steps=3)
    flow_id = fixture_flow_id(10)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=10, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=10, data="temperature=25.0", flow_id=flow_id
        ),
        tick=2,
    )
    with pytest.raises(TimeoutError, match="timeout window"):
        flow.observe(build_ack("ndn/local/sensor", seq=10, flow_id=flow_id), tick=6)
    assert flow.completed is False
    assert flow.status() == "timed_out"


def test_timed_out_flow_accepts_fresh_request_and_preserves_completed_replay_cache() -> (
    None
):
    flow = FlowState(timeout_steps=3, completed_cache_size=2)

    flow.observe(
        build_request(
            "ndn/local/sensor", seq=95, interest="telemetry/latest", flow_id="flow-a"
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=95, data="temperature=25.0", flow_id="flow-a"
        ),
        tick=2,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=95, flow_id="flow-a"), tick=3)

    flow.observe(
        build_request(
            "ndn/local/sensor", seq=96, interest="telemetry/latest", flow_id="flow-b"
        ),
        tick=4,
    )

    with pytest.raises(TimeoutError, match="timeout window"):
        flow.observe(build_ack("ndn/local/sensor", seq=96, flow_id="flow-b"), tick=8)

    assert flow.status() == "timed_out"
    assert flow.completed_flow_ids == ["flow-a"]

    flow.observe(
        build_request(
            "ndn/local/sensor", seq=97, interest="telemetry/history", flow_id="flow-c"
        ),
        tick=9,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=97, data="temperature=26.0", flow_id="flow-c"
        ),
        tick=10,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=97, flow_id="flow-c"), tick=11)

    assert flow.completed is True
    assert flow.active_flow_id == "flow-c"
    assert flow.completed_flow_ids == ["flow-a", "flow-c"]

    with pytest.raises(ValueError, match="completed flow identity"):
        flow.observe(build_ack("ndn/local/sensor", seq=95, flow_id="flow-a"), tick=12)


def test_discovery_does_not_refresh_active_request_timeout_window() -> None:
    flow = FlowState(timeout_steps=3)
    flow_id = fixture_flow_id(101)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=101, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(build_discovery("ndn/local/nearby"), tick=4)

    with pytest.raises(TimeoutError, match="timeout window"):
        flow.observe(
            build_response(
                "ndn/local/sensor", seq=101, data="temperature=25.0", flow_id=flow_id
            ),
            tick=5,
        )

    assert flow.status() == "timed_out"


def test_retransmission_budget_exhaustion_is_rejected() -> None:
    flow = FlowState(timeout_steps=3, max_retries=2)
    flow_id = fixture_flow_id(11)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=11, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=11, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=5,
    )
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=11, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=9,
    )
    with pytest.raises(TimeoutError, match="budget exhausted"):
        flow.observe(
            build_request(
                "ndn/local/sensor", seq=11, interest="telemetry/latest", flow_id=flow_id
            ),
            tick=13,
        )
    assert flow.status() == "timed_out"


def test_retransmission_after_response_is_rejected() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(12)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=12, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=12, data="temperature=25.0", flow_id=flow_id
        ),
        tick=2,
    )
    with pytest.raises(ValueError, match="response arrived"):
        flow.observe(
            build_request(
                "ndn/local/sensor", seq=12, interest="telemetry/latest", flow_id=flow_id
            ),
            tick=3,
        )


def test_duplicate_response_with_same_payload_is_tolerated_until_ack() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(13)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=13, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=13, data="temperature=25.0", flow_id=flow_id
        ),
        tick=2,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=13, data="temperature=25.0", flow_id=flow_id
        ),
        tick=3,
    )
    flow.observe(build_ack("ndn/local/sensor", seq=13, flow_id=flow_id), tick=4)
    assert flow.completed is True
    assert flow.status() == "completed"


def test_conflicting_duplicate_response_is_rejected() -> None:
    flow = FlowState()
    flow_id = fixture_flow_id(14)
    flow.observe(
        build_request(
            "ndn/local/sensor", seq=14, interest="telemetry/latest", flow_id=flow_id
        ),
        tick=1,
    )
    flow.observe(
        build_response(
            "ndn/local/sensor", seq=14, data="temperature=25.0", flow_id=flow_id
        ),
        tick=2,
    )
    with pytest.raises(ValueError, match="Conflicting duplicate response"):
        flow.observe(
            build_response(
                "ndn/local/sensor", seq=14, data="temperature=99.0", flow_id=flow_id
            ),
            tick=3,
        )


def test_discovery_packet_is_decoded_as_discovery_kind() -> None:
    """Discovery packets use msgType 0 but decode to kind='discovery'."""
    disc = build_discovery("ndn/local/sensor")
    wire = disc.encode_levis()
    assert wire[28] & 0x07 == 0  # msgType on wire is 0 (DiscoveryRequest)

    decoded = Packet.decode_levis(wire)
    assert decoded.kind == "discovery"
    assert decoded.payload == {"probe": True}


def test_all_five_packet_types_round_trip() -> None:
    """Every message type round-trips through Levis encoding."""
    name = "ndn/local/sensor"
    packets = [
        build_discovery(name),
        build_request(name, seq=1, interest="test"),
        build_response(name, seq=1, data="ok"),
        build_ack(name, seq=1),
    ]

    for pkt in packets:
        wire = pkt.encode_levis()
        restored = Packet.decode_levis(wire)
        assert restored.kind == pkt.kind
        assert restored.name == pkt.name
        assert restored.payload == pkt.payload
        assert restored.verify()


# ---------------------------------------------------------------------------
# Fragmentation
# ---------------------------------------------------------------------------
def test_fragmentation_round_trip() -> None:
    """Fragment and reassemble recovers the original packet."""
    # Create a packet with a large payload to trigger fragmentation.
    large_data = "x" * 500
    packet = build_response(
        "ndn/local/sensor", seq=42, data=large_data, flow_id="flow-frag"
    )

    fragments = fragment_packet(packet, mtu=200)
    assert len(fragments) > 1

    reassembled = reassemble_fragments(fragments)
    assert reassembled.kind == packet.kind
    assert reassembled.name == packet.name
    assert reassembled.payload == packet.payload


def test_fragmentation_single_fragment_is_noop() -> None:
    """A small packet fragments to a single fragment (raw bytes)."""
    packet = build_discovery("ndn/local/sensor")
    fragments = fragment_packet(packet)
    assert len(fragments) == 1
    # Single fragment should be valid Levis wire bytes.
    assert isinstance(fragments[0], bytes)
    assert len(fragments[0]) >= 39  # at least header
    # Round-trip should recover original.
    reassembled = reassemble_fragments(fragments)
    assert reassembled.kind == packet.kind
    assert reassembled.name == packet.name


def test_reassemble_rejects_empty_list() -> None:
    with pytest.raises(ValueError, match="No fragments"):
        reassemble_fragments([])


def test_fragmentation_reassemble_concat_payload() -> None:
    """Reassembled packet has concatenated JSON payload."""
    data = "a" * 3000
    packet = build_response(
        "ndn/local/sensor", seq=1, data=data, flow_id="flow-frag-2"
    )

    fragments = fragment_packet(packet, mtu=500)
    assert len(fragments) > 1

    reassembled = reassemble_fragments(fragments)
    assert reassembled.payload["data"] == data
    assert reassembled.payload["flow_id"] == "flow-frag-2"


# ---------------------------------------------------------------------------
# Resilience matrix
# ---------------------------------------------------------------------------
def test_resilience_matrix_summary_matches_expected_outcomes() -> None:
    payload = run_matrix()
    assert payload["scenario_count"] == 8
    assert payload["generated_at"].endswith("+00:00")
    assert payload["summary"] == {"completed": 3, "rejected": 5, "incomplete": 0}

    cases = {item["scenario"]: item for item in payload["scenarios"]}
    assert cases["in_order"]["metrics"]["packet_count"] == 4
    assert cases["in_order"]["metrics"]["first_tick"] == 0
    assert cases["in_order"]["metrics"]["last_tick"] == 3
    assert cases["in_order"]["metrics"]["elapsed_ticks"] == 2
    assert cases["in_order"]["metrics"]["first_request_tick"] == 1
    assert cases["in_order"]["metrics"]["first_response_tick"] == 2
    assert cases["in_order"]["metrics"]["ack_tick"] == 3
    assert cases["in_order"]["metrics"]["response_latency_ticks"] == 1
    assert cases["in_order"]["metrics"]["completion_latency_ticks"] == 2
    assert cases["in_order"]["metrics"]["terminal_status"] == "completed"

    assert cases["missing_ack_timeout"]["metrics"]["completion_latency_ticks"] is None
    assert cases["missing_ack_timeout"]["metrics"]["elapsed_ticks"] == 5


def test_run_stress_matrix_includes_bounded_replay_adversarial_cases() -> None:
    payload = run_stress_matrix()

    cases = {item["scenario"]: item for item in payload["scenarios"]}

    assert cases["stale_replayed_response_after_completion"]["outcome"] == "rejected"
    assert "completed flow identity" in (
        cases["stale_replayed_response_after_completion"]["error"] or ""
    )
    assert cases["stale_response_old_flow_against_seq_reuse"]["outcome"] == "rejected"
    assert "completed flow identity" in (
        cases["stale_response_old_flow_against_seq_reuse"]["error"] or ""
    )


def test_run_stress_matrix_maps_loss_budget_and_adversarial_failures() -> None:
    payload = run_stress_matrix()

    assert payload["loss_sweep"]["max_consecutive_losses_tolerated"] == 2
    assert payload["scenario_count"] == 8
    assert payload["summary"] == {"completed": 3, "rejected": 4, "timed_out": 1}
    assert payload["manuscript_summary"]["completed_scenarios"] == 3
    assert payload["manuscript_summary"]["timed_out_scenarios"] == 1
    assert payload["manuscript_summary"]["rejected_scenarios"] == 4

    # Transport profile should be present with Levis encoding sizes.
    tp = payload["transport_profile"]
    assert len(tp["packet_encodings"]) == 4
    for enc in tp["packet_encodings"]:
        assert enc["binary_bytes"] > 0
        assert enc["json_bytes"] >= enc["binary_bytes"]

    cases = {item["scenario"]: item for item in payload["scenarios"]}
    assert cases["loss_budget_0"]["outcome"] == "completed"
    assert cases["loss_budget_0"]["retry_count"] == 0
    assert cases["loss_budget_0"]["metrics"]["completion_latency_ticks"] == 2
    assert cases["loss_budget_1"]["outcome"] == "completed"
    assert cases["loss_budget_1"]["retry_count"] == 1
    assert cases["loss_budget_1"]["metrics"]["completion_latency_ticks"] == 6
    assert cases["loss_budget_2"]["outcome"] == "completed"
    assert cases["loss_budget_2"]["retry_count"] == 2
    assert cases["loss_budget_2"]["metrics"]["completion_latency_ticks"] == 10
    assert cases["loss_budget_3"]["outcome"] == "timed_out"
    assert cases["loss_budget_3"]["metrics"]["completion_latency_ticks"] is None
    assert "budget exhausted" in (cases["loss_budget_3"]["error"] or "")
    assert cases["reordered_ack_after_retry"]["outcome"] == "rejected"
    assert cases["conflicting_duplicate_after_retry"]["outcome"] == "rejected"
    assert cases["stale_response_old_flow_against_seq_reuse"]["retry_count"] == 0

    # Check loss sweep latency trace structure.
    assert len(payload["loss_sweep"]["latency_trace"]) == 4
    for item in payload["loss_sweep"]["latency_trace"]:
        assert "scenario" in item
        assert "loss_budget" in item
        assert "outcome" in item


def test_build_stress_bundle_returns_manuscript_ready_exports() -> None:
    payload = run_stress_matrix()

    bundle = build_stress_bundle(payload)

    assert sorted(bundle) == [
        "figure-series.json",
        "loss-sweep.csv",
        "stress-matrix.json",
        "stress-summary.md",
    ]
    assert "# P2P-ICN Stress Manuscript Summary" in bundle["stress-summary.md"]
    assert "| 3 | timed_out | — | — | 4 |" in bundle["stress-summary.md"]
    assert (
        "scenario,loss_budget,retry_count,outcome,completion_latency_ticks,response_latency_ticks,packet_count"
        in bundle["loss-sweep.csv"]
    )
    assert '"max_consecutive_losses_tolerated": 2' in bundle["figure-series.json"]
    assert json.loads(bundle["stress-matrix.json"])["summary"] == payload["summary"]


def test_main_stress_mode_writes_requested_output_path_and_bundle(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_path = tmp_path / "stress.json"
    bundle_dir = tmp_path / "bundle"

    resilience.main(
        ["--mode", "stress", "--output", str(out_path), "--bundle-dir", str(bundle_dir)]
    )

    saved = out_path.read_text(encoding="utf-8")
    assert '"max_consecutive_losses_tolerated": 2' in saved
    assert (bundle_dir / "stress-summary.md").exists() is True
    assert (bundle_dir / "loss-sweep.csv").exists() is True
    assert (bundle_dir / "figure-series.json").exists() is True
    assert (bundle_dir / "stress-matrix.json").exists() is True
    captured = capsys.readouterr()
    assert str(out_path) in captured.out
    assert str(bundle_dir / "stress-summary.md") in captured.out


def test_save_stress_bundle_writes_bundle_files(tmp_path: Path) -> None:
    payload = run_stress_matrix()

    written_paths = save_stress_bundle(payload, tmp_path / "exports")

    assert sorted(path.name for path in written_paths) == [
        "figure-series.json",
        "loss-sweep.csv",
        "stress-matrix.json",
        "stress-summary.md",
    ]
    assert (tmp_path / "exports" / "loss-sweep.csv").read_text(encoding="utf-8").count(
        "loss_budget_"
    ) == 4
    assert '"scenario_count": 8' in (
        tmp_path / "exports" / "stress-matrix.json"
    ).read_text(encoding="utf-8")


def test_build_figure_pack_returns_svg_figures_and_notes() -> None:
    from p2p_icn_protocol import build_figure_pack

    figure_series = json.loads(
        build_stress_bundle(run_stress_matrix())["figure-series.json"]
    )

    figure_pack = build_figure_pack(figure_series)

    assert sorted(figure_pack) == [
        "figure-notes.md",
        "loss-latency.svg",
        "packet-count.svg",
        "wire-bytes.svg",
    ]
    assert "P2P-ICN resilience latency sweep" in figure_pack["loss-latency.svg"]


def test_save_figure_pack_and_cli_write_requested_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    figure_series_path = tmp_path / "figure-series.json"
    figure_series_path.write_text(
        build_stress_bundle(run_stress_matrix())["figure-series.json"], encoding="utf-8"
    )

    written_paths = save_figure_pack(
        json.loads(figure_series_path.read_text(encoding="utf-8")), tmp_path / "figures"
    )

    assert sorted(path.name for path in written_paths) == [
        "figure-notes.md",
        "loss-latency.svg",
        "packet-count.svg",
        "wire-bytes.svg",
    ]
    assert (tmp_path / "figures" / "packet-count.svg").exists() is True
    assert (tmp_path / "figures" / "wire-bytes.svg").exists() is True

    manuscript.main(
        [str(figure_series_path), "--output-dir", str(tmp_path / "cli-figures")]
    )
    captured = capsys.readouterr()
    assert str(figure_series_path) in captured.out
    assert str(tmp_path / "cli-figures" / "loss-latency.svg") in captured.out


def test_build_figure_pack_supports_transport_benchmark_exports() -> None:
    from p2p_icn_protocol import build_figure_pack

    figure_series = json.loads(
        build_transport_benchmark_bundle(
            run_transport_benchmark(iterations=4, loopback_iterations=2)
        )["figure-series.json"]
    )

    figure_pack = build_figure_pack(figure_series)

    assert "transport-wire-bytes.svg" in figure_pack
    assert (
        "P2P-ICN transport wire bytes by packet sample"
        in figure_pack["transport-wire-bytes.svg"]
    )


def test_save_figure_pack_and_cli_support_transport_benchmark_exports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    figure_series_path = tmp_path / "transport-figure-series.json"
    figure_series_path.write_text(
        build_transport_benchmark_bundle(
            run_transport_benchmark(iterations=3, loopback_iterations=2)
        )["figure-series.json"],
        encoding="utf-8",
    )

    written_paths = save_figure_pack(
        json.loads(figure_series_path.read_text(encoding="utf-8")),
        tmp_path / "transport-figures",
    )

    assert sorted(path.name for path in written_paths) == [
        "figure-notes.md",
        "loopback-latency-p95.svg",
        "loopback-throughput.svg",
        "transport-round-trip.svg",
        "transport-wire-bytes.svg",
    ]
    assert (tmp_path / "transport-figures" / "loopback-throughput.svg").exists() is True

    manuscript.main(
        [
            str(figure_series_path),
            "--output-dir",
            str(tmp_path / "transport-cli-figures"),
        ]
    )
    captured = capsys.readouterr()
    assert str(figure_series_path) in captured.out
    assert (
        str(tmp_path / "transport-cli-figures" / "transport-wire-bytes.svg")
        in captured.out
    )


def test_main_baseline_mode_rejects_bundle_dir(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="only supported with --mode stress"):
        resilience.main(
            [
                "--output",
                str(tmp_path / "baseline.json"),
                "--bundle-dir",
                str(tmp_path / "bundle"),
            ]
        )


def test_save_matrix_writes_requested_output_path(tmp_path: Path) -> None:
    payload = run_matrix()
    out_path = tmp_path / "matrix.json"
    saved = save_matrix(payload, out_path)
    assert saved == out_path
    assert out_path.exists() is True
    text = out_path.read_text(encoding="utf-8")
    assert '"scenario_count": 8' in text


def test_save_matrix_default_output_is_mode_aware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_source = tmp_path / "src" / "p2p_icn_protocol" / "resilience.py"
    fake_source.parent.mkdir(parents=True, exist_ok=True)
    fake_source.write_text("# test shim\n", encoding="utf-8")
    monkeypatch.setattr(resilience, "__file__", str(fake_source))
    today = resilience.datetime.now(resilience.UTC).date().isoformat()

    baseline_path = save_matrix(run_matrix())
    stress_path = save_matrix(run_stress_matrix())

    assert baseline_path == tmp_path / "artifacts" / f"{today}-resilience-matrix.json"
    assert stress_path == tmp_path / "artifacts" / f"{today}-stress-matrix.json"
    assert baseline_path != stress_path


# ---------------------------------------------------------------------------
# Transport benchmarks
# ---------------------------------------------------------------------------
def test_build_benchmark_samples_cover_discovery_and_flow_packets() -> None:
    samples = build_benchmark_samples()

    assert [sample.name for sample in samples] == [
        "discovery",
        "request",
        "response",
        "bulk_response",
        "ack",
    ]
    assert samples[0].packet.kind == "discovery"
    assert samples[1].packet.payload["flow_id"] == "flow-41"
    assert samples[2].packet.payload["flow_id"] == "flow-42"
    assert samples[3].packet.payload["flow_id"] == "flow-44"
    assert samples[4].packet.payload["flow_id"] == "flow-43"
    assert len(samples[3].packet.payload["data"]) > len(
        samples[2].packet.payload["data"]
    )


def test_run_transport_benchmark_reports_levis_and_auth_overhead() -> None:
    payload = run_transport_benchmark(iterations=5)

    assert payload["iterations"] == 5
    assert payload["notes"]["scope"].startswith("Microbenchmark")
    assert len(payload["results"]) == 10  # 5 samples × 2 modes (plain + auth)

    # Authenticated should have larger wire bytes than plain.
    assert (
        payload["summary"]["authenticated_levis"]["average_wire_bytes"]
        > payload["summary"]["levis"]["average_wire_bytes"]
    )

    # Auth overhead comparison should exist.
    assert (
        payload["comparisons"]["authenticated_over_plain"]["wire_bytes_overhead"] > 0
    )


def test_run_transport_benchmark_reports_live_loopback_summary_when_requested() -> None:
    payload = run_transport_benchmark(iterations=5, loopback_iterations=2)

    loopback = payload["live_loopback"]
    assert loopback["iterations"] == 2
    assert loopback["notes"]["scope"].startswith("Localhost TCP echo benchmark")
    assert len(loopback["results"]) == 10  # 5 samples × 2 modes
    assert (
        loopback["summary"]["authenticated_levis"]["average_wire_bytes"]
        > loopback["summary"]["levis"]["average_wire_bytes"]
    )
    assert loopback["summary"]["levis"]["average_round_trip_ns"] > 0
    assert loopback["summary"]["levis"]["p50_round_trip_ns"] > 0
    assert (
        loopback["summary"]["levis"]["p95_round_trip_ns"]
        >= loopback["summary"]["levis"]["p50_round_trip_ns"]
    )
    assert (
        loopback["results"][0]["max_round_trip_ns"]
        >= loopback["results"][0]["min_round_trip_ns"]
    )
    assert (
        loopback["summary"]["authenticated_levis"]["throughput_bytes_per_second"] > 0
    )


def test_run_transport_benchmark_rejects_zero_iterations() -> None:
    with pytest.raises(ValueError, match="iterations"):
        run_transport_benchmark(iterations=0)

    with pytest.raises(ValueError, match="loopback_iterations"):
        run_transport_benchmark(iterations=1, loopback_iterations=-1)


def test_build_transport_benchmark_bundle_emits_publication_facing_files() -> None:
    payload = run_transport_benchmark(iterations=4, loopback_iterations=2)

    bundle = build_transport_benchmark_bundle(payload)

    assert "transport-summary.md" in bundle
    assert "transport-summary.csv" in bundle
    assert "transport-benchmark.json" in bundle
    assert "figure-series.json" in bundle
    assert "Transport benchmark summary" in bundle["transport-summary.md"]
    assert "not end-to-end network throughput" in bundle["transport-summary.md"]

    figure_payload = json.loads(bundle["figure-series.json"])
    assert len(figure_payload["mode_summary"]) == 2  # levis + authenticated_levis
    assert len(figure_payload["per_sample_wire_bytes"]) == 5


def test_save_transport_benchmark_bundle_writes_all_files(tmp_path: Path) -> None:
    payload = run_transport_benchmark(iterations=3, loopback_iterations=2)

    written = save_transport_benchmark_bundle(payload, tmp_path / "bundle")

    names = {path.name for path in written}
    assert "transport-summary.md" in names
    assert "transport-summary.csv" in names
    assert "transport-benchmark.json" in names
    assert "figure-series.json" in names
    assert all(path.exists() for path in written)


def test_save_transport_benchmark_default_path_and_cli_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_source = tmp_path / "src" / "p2p_icn_protocol" / "transport.py"
    fake_source.parent.mkdir(parents=True, exist_ok=True)
    fake_source.write_text("# test shim\n", encoding="utf-8")
    monkeypatch.setattr(transport, "__file__", str(fake_source))
    today = transport.datetime.now(transport.UTC).date().isoformat()

    payload = run_transport_benchmark(iterations=3)
    saved = save_transport_benchmark(payload)
    assert saved == tmp_path / "artifacts" / f"{today}-transport-benchmark.json"
    assert saved.exists() is True

    explicit = tmp_path / "benchmarks" / "transport.json"
    bundle_dir = tmp_path / "bundle"
    transport.main(
        [
            "--iterations",
            "2",
            "--output",
            str(explicit),
            "--bundle-dir",
            str(bundle_dir),
        ]
    )
    captured = capsys.readouterr()
    assert str(explicit) in captured.out
    assert str(bundle_dir) in captured.out
    assert '"authenticated_levis"' in captured.out
    assert explicit.exists() is True
    assert (bundle_dir / "transport-summary.md").exists() is True


def test_reassemble_rejects_trailing_missing_fragment_and_corrupted_checksum() -> None:
    from p2p_icn_protocol.fragmentation import fragment_packet, reassemble_fragments

    pkt = build_response(
        "ndn/local/sensor",
        seq=5,
        data="A" * 200,
        flow_id=fixture_flow_id(5),
    )
    frags = fragment_packet(pkt, mtu=100)
    assert len(frags) >= 2

    # Dropping trailing fragment must fail with missing fragments even when seqNum has no gap.
    with pytest.raises(ValueError, match="Missing fragments"):
        reassemble_fragments(frags[:-1])

    # Corrupting a header byte must fail checksum verification.
    corrupted = bytearray(frags[0])
    corrupted[0] ^= 0xFF
    with pytest.raises(ValueError, match="checksum mismatch"):
        reassemble_fragments([bytes(corrupted), *frags[1:]])


def test_discovery_response_encodes_wire_type_1_and_bypasses_flowstate() -> None:
    from p2p_icn_protocol.protocol import build_discovery_response

    pkt = build_discovery_response("ndn/local/sensor", ["ndn/local/sensor/temperature"], seq=3)
    wire = pkt.encode_levis()
    assert (wire[28] & 0x07) == 1
    decoded = Packet.decode_levis(wire)
    assert decoded.kind == "discovery_response"
    assert decoded.payload == {"services": ["ndn/local/sensor/temperature"]}

    flow = FlowState()
    flow.observe(decoded, tick=1)
    assert flow.status() == "idle"


def test_fragmented_response_reassembles_verifies_and_completes_flowstate() -> None:
    from p2p_icn_protocol.fragmentation import fragment_packet, reassemble_fragments

    flow = FlowState()
    req = build_request("ndn/local/sensor", seq=7, interest="telemetry/latest", flow_id="flow-frag-7")
    flow.observe(req, tick=1)

    resp = build_response("ndn/local/sensor", seq=7, data="T" * 300, flow_id="flow-frag-7")
    frags = fragment_packet(resp, mtu=120)
    assert len(frags) >= 3

    rebuilt = reassemble_fragments(list(reversed(frags)), seq=7)
    assert rebuilt.verify() is True
    assert rebuilt.payload["data"] == "T" * 300

    flow.observe(rebuilt, tick=2)
    assert flow.status() == "awaiting_ack"
    flow.observe(build_ack("ndn/local/sensor", seq=7, flow_id="flow-frag-7"), tick=3)
    assert flow.status() == "completed"


def test_tcp_frame_size_validation_rejects_oversized_and_zero_frames() -> None:
    from p2p_icn_protocol.tcp_transport import MAX_FRAME_BYTES, _validate_frame_size

    assert _validate_frame_size(39) == 39
    with pytest.raises(ValueError, match="out of bounds"):
        _validate_frame_size(0)
    with pytest.raises(ValueError, match="out of bounds"):
        _validate_frame_size(MAX_FRAME_BYTES + 1)

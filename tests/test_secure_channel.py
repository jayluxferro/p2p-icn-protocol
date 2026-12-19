from __future__ import annotations

import pytest

from p2p_icn_protocol import (
    AEAD_OVERHEAD_BYTES,
    BinarySecureChannel,
    build_request,
)


def test_binary_secure_channel_round_trip_and_33b_overhead():
    tx = BinarySecureChannel(secret="test-secret", channel_id="lan-a", salt=b"\x11\x22\x33\x44")
    rx = BinarySecureChannel(secret="test-secret", channel_id="lan-a")

    pkt = build_request("ndn/local/sensor/temperature", seq=7, interest="ndn/local/sensor/temperature")
    plain = pkt.encode_levis()
    wire = tx.encode(pkt)

    assert len(wire) == len(plain) + AEAD_OVERHEAD_BYTES
    assert AEAD_OVERHEAD_BYTES == 33
    # Confidentiality: plaintext JSON must not appear in encrypted wire bytes
    assert b"temperature" not in wire
    assert b"flow_id" not in wire

    decoded = rx.decode(wire)
    assert decoded.encode_levis() == plain


def test_binary_secure_channel_rejects_tampering_and_wrong_channel():
    tx = BinarySecureChannel(secret="secret-a", channel_id="lan-a", salt=b"\x01\x02\x03\x04")
    rx = BinarySecureChannel(secret="secret-a", channel_id="lan-a")
    other_ch = BinarySecureChannel(secret="secret-a", channel_id="lan-b")
    wrong_key = BinarySecureChannel(secret="secret-b", channel_id="lan-a")

    wire = tx.encode(build_request("ndn/test", seq=1, interest="ndn/test"))

    with pytest.raises(ValueError, match="channel_id mismatch"):
        other_ch.decode(wire)
    with pytest.raises(ValueError, match="authentication failed"):
        wrong_key.decode(wire)

    # Flip a ciphertext byte
    tampered = bytearray(wire)
    tampered[25] ^= 0xFF
    with pytest.raises(ValueError, match="authentication failed"):
        rx.decode(bytes(tampered))

    # Flip a counter bit in AAD (counter 1 -> 3)
    tampered_aad = bytearray(wire)
    tampered_aad[16] ^= 0x02
    with pytest.raises(ValueError, match="authentication failed"):
        rx.decode(bytes(tampered_aad))


def test_binary_secure_channel_64bit_sliding_window_and_delayed_replay():
    tx = BinarySecureChannel(secret="secret-a", channel_id="lan-a", salt=b"\xaa\xbb\xcc\xdd")
    rx = BinarySecureChannel(secret="secret-a", channel_id="lan-a")
    pkt = build_request("ndn/test", seq=1, interest="ndn/test")

    w1 = tx.encode(pkt, counter=1)
    w2 = tx.encode(pkt, counter=2)
    w5 = tx.encode(pkt, counter=5)
    w70 = tx.encode(pkt, counter=70)

    # Out-of-order delivery within 64-packet window succeeds
    rx.decode(w5)
    rx.decode(w2)
    rx.decode(w1)

    # Immediate duplicate rejected
    with pytest.raises(ValueError, match="replay detected"):
        rx.decode(w2)

    # Advance past 64 packets -> delayed replay of w1 permanently rejected!
    rx.decode(w70)
    with pytest.raises(ValueError, match="outside 64-packet replay window"):
        rx.decode(w1)

    # Forged high-counter packet must NOT shift max_counter
    forged = bytearray(tx.encode(pkt, counter=999))
    forged[-1] ^= 0x01
    with pytest.raises(ValueError, match="authentication failed"):
        rx.decode(bytes(forged))

    # Counter 69 (still inside window of 70) must still succeed
    rx.decode(tx.encode(pkt, counter=69))

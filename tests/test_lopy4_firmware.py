"""Regression tests for the zero-dependency ESP32 MicroPython Levis firmware codec."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

from p2p_icn_protocol.hash import internet_checksum16 as ref_checksum16
from p2p_icn_protocol.protocol import Packet

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def _load_levis_mpy():
    spec = importlib.util.spec_from_file_location("levis_mpy", ROOT / "firmware" / "lopy4" / "levis_mpy.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_lopy4_blake2b224_matches_stdlib() -> None:
    mpy = _load_levis_mpy()
    for name in ("", "test", "ndn/local/sensor/temperature", "a" * 200):
        expected = hashlib.blake2b(name.encode("utf-8"), digest_size=28).digest()
        assert mpy.blake2b224(name) == expected


def test_lopy4_checksum_matches_reference() -> None:
    mpy = _load_levis_mpy()
    for sample in (b"\x00" * 37, bytes(range(37)), b"\xff" * 37):
        assert mpy.internet_checksum16(sample) == ref_checksum16(sample)


def test_lopy4_golden_fixtures_bit_for_bit() -> None:
    mpy = _load_levis_mpy()
    for fname in (
        "packet-discovery.bin",
        "packet-request.bin",
        "packet-response.bin",
        "packet-ack.bin",
    ):
        raw = (FIXTURES / fname).read_bytes()
        h, mtype, seq, slen, payload = mpy.decode_levis(raw, parse_json=True)
        re_encoded = mpy.encode_levis(h, mtype, seq, payload, slen)
        assert re_encoded == raw, f"Bit mismatch on {fname}"

        # Cross-check against reference Python Packet codec
        ref_pkt = Packet.decode_levis(raw)
        assert h == ref_pkt.name
        assert seq == ref_pkt.seq
        assert payload == ref_pkt.payload


def test_lopy4_raw_bytes_payload_roundtrip() -> None:
    mpy = _load_levis_mpy()
    h = mpy.blake2b224("ndn/local/sensor/temperature")
    body = b"1|36.14C;37.3%|" + b"x" * 49
    wire = mpy.encode_levis(h, mpy.MSG_RESPONSE, 42, body)
    dh, mt, sq, sl, out = mpy.decode_levis(wire, parse_json=False)
    assert (dh, mt, sq, sl, out) == (h, mpy.MSG_RESPONSE, 42, 1, body)

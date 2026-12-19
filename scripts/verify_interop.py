#!/usr/bin/env python3
"""Automated three-language Levis interoperability verification.

Verifies:
1. Golden binary fixture decoding (all 4 single packet types, 2-fragment
   out-of-order reassembly, and AuthenticatedChannel HMAC-SHA256 verification)
   across Python, TypeScript (../levis-ts-client), and Go (../levis-go).
2. Stress-matrix JSON structural parity across Python, TypeScript, and Go
   (identical across all 8 scenarios, loss_sweep, transport_profile, and
   manuscript_summary, excluding only generated_at).

Writes a reproducible JSON report to artifacts/interop-verification.json.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT / "fixtures"
GO_REPO = ROOT.parent / "levis-go"
TS_REPO = ROOT.parent / "levis-ts-client"

AUTH_FIXTURE_SECRET = "levis-golden-fixture-key"
AUTH_FIXTURE_CHANNEL = "lan-a"


def find_go_binary() -> str:
    """Find a Go >= 1.25 binary if present, otherwise fall back to PATH go."""
    candidates = [
        Path.home() / "go/bin/go1.25.12",
        Path.home() / "go/bin/go1.26.9",
        Path.home() / "go/bin/go1.27.0",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    found = shutil.which("go")
    if not found:
        raise RuntimeError("No Go binary found in PATH")
    return found


def decode_fixtures_python() -> list[dict[str, Any]]:
    sys.path.insert(0, str(ROOT / "src"))
    from p2p_icn_protocol.fragmentation import reassemble_fragments
    from p2p_icn_protocol.protocol import AuthenticatedChannel, Packet
    from p2p_icn_protocol.secure_channel import BinarySecureChannel

    singles = [
        "packet-discovery.bin",
        "packet-request.bin",
        "packet-response.bin",
        "packet-ack.bin",
    ]
    records: list[dict[str, Any]] = []
    for name in singles:
        raw = (FIXTURES_DIR / name).read_bytes()
        pkt = Packet.decode_levis(raw)
        msg_type = raw[28] & 0x07
        seq_len = struct.unpack_from(">I", raw, 33)[0]
        records.append(
            {
                "file": name,
                "hash_hex": pkt.name.hex(),
                "msg_type": msg_type,
                "seq_num": pkt.seq,
                "seq_len": seq_len,
                "checksum": pkt.checksum,
                "wire_bytes": len(raw),
                "payload": pkt.payload,
            }
        )

    frag0 = (FIXTURES_DIR / "packet-fragmented-0.bin").read_bytes()
    frag1 = (FIXTURES_DIR / "packet-fragmented-1.bin").read_bytes()
    reassembled = reassemble_fragments([frag1, frag0])
    # Compute header checksum matching seqNum=0, seqLen=2
    from p2p_icn_protocol.hash import internet_checksum16

    hdr = bytearray(37)
    hdr[:28] = reassembled.name
    hdr[28] = 3  # Response
    struct.pack_into(">I", hdr, 29, 0)
    struct.pack_into(">I", hdr, 33, 2)
    records.append(
        {
            "file": "packet-fragmented-reassembled",
            "hash_hex": reassembled.name.hex(),
            "msg_type": 3,
            "seq_num": 0,
            "seq_len": 2,
            "checksum": internet_checksum16(bytes(hdr)),
            "wire_bytes": len(frag0) + len(frag1),
            "payload": reassembled.payload,
        }
    )

    env_raw = (FIXTURES_DIR / "envelope-auth.bin").read_bytes()
    ch = AuthenticatedChannel(secret=AUTH_FIXTURE_SECRET, channel_id=AUTH_FIXTURE_CHANNEL)
    env_pkt = ch.decode(env_raw)
    inner_raw = env_pkt.encode_levis()
    records.append(
        {
            "file": "envelope-auth.bin",
            "hash_hex": env_pkt.name.hex(),
            "msg_type": inner_raw[28] & 0x07,
            "seq_num": env_pkt.seq,
            "seq_len": struct.unpack_from(">I", inner_raw, 33)[0],
            "checksum": env_pkt.checksum,
            "wire_bytes": len(env_raw),
            "payload": env_pkt.payload,
        }
    )

    aead_raw = (FIXTURES_DIR / "envelope-aead.bin").read_bytes()
    aead_ch = BinarySecureChannel(secret=AUTH_FIXTURE_SECRET, channel_id=AUTH_FIXTURE_CHANNEL)
    aead_pkt = aead_ch.decode(aead_raw)
    aead_inner = aead_pkt.encode_levis()
    records.append(
        {
            "file": "envelope-aead.bin",
            "hash_hex": aead_pkt.name.hex(),
            "msg_type": aead_inner[28] & 0x07,
            "seq_num": aead_pkt.seq,
            "seq_len": struct.unpack_from(">I", aead_inner, 33)[0],
            "checksum": aead_pkt.checksum,
            "wire_bytes": len(aead_raw),
            "payload": aead_pkt.payload,
        }
    )
    return records


def decode_fixtures_ts() -> list[dict[str, Any]]:
    script = """
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decodePacket, encodePacket } from "./dist/codec.js";
import { reassembleFragments } from "./dist/fragmentation.js";
import { AuthenticatedChannel } from "./dist/auth.js";
import { BinarySecureChannel } from "./dist/secure-channel.js";

const dir = process.argv[1];
const secret = process.argv[2];
const channelId = process.argv[3];
const td = new TextDecoder();

function toRecord(file, wireBytes, pkt) {
  return {
    file,
    hash_hex: Buffer.from(pkt.ndnPayloadHash).toString("hex"),
    msg_type: pkt.msgType,
    seq_num: pkt.seqNum,
    seq_len: pkt.seqLen,
    checksum: pkt.checksum,
    wire_bytes: wireBytes,
    payload: pkt.optionalData ? JSON.parse(td.decode(pkt.optionalData)) : null,
  };
}

const singles = [
  "packet-discovery.bin",
  "packet-request.bin",
  "packet-response.bin",
  "packet-ack.bin",
];
const out = [];
for (const f of singles) {
  const raw = new Uint8Array(readFileSync(join(dir, f)));
  out.push(toRecord(f, raw.length, decodePacket(raw)));
}

const f0 = new Uint8Array(readFileSync(join(dir, "packet-fragmented-0.bin")));
const f1 = new Uint8Array(readFileSync(join(dir, "packet-fragmented-1.bin")));
const reassembled = reassembleFragments([f1, f0]);
const finalized = decodePacket(encodePacket(reassembled));
out.push(toRecord("packet-fragmented-reassembled", f0.length + f1.length, finalized));

const envRaw = new Uint8Array(readFileSync(join(dir, "envelope-auth.bin")));
const ch = new AuthenticatedChannel({ secret, channelId });
const envPkt = ch.decode(envRaw);
out.push(toRecord("envelope-auth.bin", envRaw.length, envPkt));

const aeadRaw = new Uint8Array(readFileSync(join(dir, "envelope-aead.bin")));
const aeadCh = new BinarySecureChannel({ secret, channelId });
const aeadPkt = aeadCh.decode(aeadRaw);
out.push(toRecord("envelope-aead.bin", aeadRaw.length, aeadPkt));

process.stdout.write(JSON.stringify(out, null, 2));
"""
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            script,
            str(FIXTURES_DIR),
            AUTH_FIXTURE_SECRET,
            AUTH_FIXTURE_CHANNEL,
        ],
        cwd=TS_REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def decode_fixtures_go(go_bin: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [
            go_bin,
            "run",
            "./cmd/levis-verify",
            f"--secret={AUTH_FIXTURE_SECRET}",
            f"--channel-id={AUTH_FIXTURE_CHANNEL}",
            str(FIXTURES_DIR),
        ],
        cwd=GO_REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def run_stress_all(go_bin: str) -> dict[str, dict[str, Any]]:
    sys.path.insert(0, str(ROOT / "src"))
    from p2p_icn_protocol.resilience import run_stress_matrix

    ts_proc = subprocess.run(
        ["node", "dist/resilience.js", "--mode", "stress"],
        cwd=TS_REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    go_proc = subprocess.run(
        [go_bin, "run", "./cmd/levis-resilience"],
        cwd=GO_REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    return {
        "python": run_stress_matrix(),
        "typescript": json.loads(ts_proc.stdout),
        "go": json.loads(go_proc.stdout),
    }


def strip_timestamp(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "generated_at"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify 3-language Levis interop.")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "interop-verification.json",
    )
    args = parser.parse_args()

    go_bin = find_go_binary()

    # Ensure TS is compiled
    subprocess.run(["npm", "run", "build"], cwd=TS_REPO, check=True, capture_output=True)

    py_fix = decode_fixtures_python()
    ts_fix = decode_fixtures_ts()
    go_fix = decode_fixtures_go(go_bin)

    fixtures_py_ts = py_fix == ts_fix
    fixtures_py_go = py_fix == go_fix
    fixtures_all_equal = fixtures_py_ts and fixtures_py_go

    stress = run_stress_all(go_bin)
    py_s = strip_timestamp(stress["python"])
    ts_s = strip_timestamp(stress["typescript"])
    go_s = strip_timestamp(stress["go"])

    stress_py_ts = py_s == ts_s
    stress_py_go = py_s == go_s
    stress_all_equal = stress_py_ts and stress_py_go

    report = {
        "verified_at": datetime.now(UTC).isoformat(),
        "fixture_count": 7,
        "decoded_checks": len(py_fix),
        "fixtures_python_equals_typescript": fixtures_py_ts,
        "fixtures_python_equals_go": fixtures_py_go,
        "fixtures_all_equal": fixtures_all_equal,
        "stress_python_equals_typescript": stress_py_ts,
        "stress_python_equals_go": stress_py_go,
        "stress_all_equal": stress_all_equal,
        "decoded_records": py_fix,
        "stress_summary": py_s["summary"],
        "manuscript_summary": py_s["manuscript_summary"],
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Fixtures 3-way match (8 .bin files): {fixtures_all_equal}")
    print(f"Stress matrix 3-way match (8 scenarios): {stress_all_equal}")
    print(f"Report written to: {args.output}")

    if not fixtures_all_equal:
        print("MISMATCH in fixtures!", file=sys.stderr)
        if not fixtures_py_ts:
            print("PY:", json.dumps(py_fix, indent=2), file=sys.stderr)
            print("TS:", json.dumps(ts_fix, indent=2), file=sys.stderr)
        if not fixtures_py_go:
            print("PY:", json.dumps(py_fix, indent=2), file=sys.stderr)
            print("GO:", json.dumps(go_fix, indent=2), file=sys.stderr)
        return 1

    if not stress_all_equal:
        print("MISMATCH in stress matrix!", file=sys.stderr)
        for lang, doc in [("typescript", ts_s), ("go", go_s)]:
            if doc != py_s:
                for k in sorted(set(py_s) | set(doc)):
                    if py_s.get(k) != doc.get(k):
                        print(f"Diff {lang}.{k}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Container-to-container Python TCP client benchmark against a Levis Go TCP server.

Note: Head-to-head UDP/CoAP/MQTT and stochastic loss benchmarks live in
`scripts/container_eval_baselines.py`; DTLS PSK self-tests live in `deploy/dtls.py`.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from statistics import fmean

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from p2p_icn_protocol.protocol import (
    AuthenticatedChannel,
    Packet,
    build_request,
)

DEFAULT_SECRET = "levis-container-bench-secret"
DEFAULT_CHANNEL = "lan-a"


def read_proc_rss_mb() -> tuple[float, float]:
    rss = 0.0
    hwm = 0.0
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = float(line.split()[1]) / 1024.0
            elif line.startswith("VmHWM:"):
                hwm = float(line.split()[1]) / 1024.0
    except OSError:
        pass
    return rss, hwm


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> bytes:
    n = struct.unpack(">I", recv_exact(sock, 4))[0]
    return recv_exact(sock, n)


def pct(sorted_vals: list[float], p: float) -> float:
    return sorted_vals[int((len(sorted_vals) - 1) * p)]


def run_tcp_bench(host: str, port: int, auth: bool, iterations: int, sizes: list[int]) -> dict:
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ch = AuthenticatedChannel(secret=DEFAULT_SECRET, channel_id=DEFAULT_CHANNEL, replay_window_size=64) if auth else None

    results = []
    try:
        for sz in sizes:
            data = "x" * sz
            # Warmup
            for w in range(5):
                req = build_request("ndn/local/sensor", seq=w + 1, interest=data, flow_id=f"pyw-{sz}-{w}")
                wire = ch.encode(req) if ch else req.encode_levis()
                send_frame(sock, wire)
                reply = recv_frame(sock)
                _ = ch.decode(reply) if ch else Packet.decode_levis(reply)

            samples = []
            wire_bytes = 0
            for i in range(iterations):
                req = build_request("ndn/local/sensor", seq=i + 1, interest=data, flow_id=f"py-{sz}-{i}")
                t0 = time.perf_counter_ns()
                wire = ch.encode(req) if ch else req.encode_levis()
                wire_bytes = len(wire)
                send_frame(sock, wire)
                reply = recv_frame(sock)
                resp = ch.decode(reply) if ch else Packet.decode_levis(reply)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                assert resp.kind == "response"
                assert resp.payload.get("data") == data
                samples.append(dt_ms)

            samples.sort()
            results.append(
                {
                    "payload_bytes": sz,
                    "wire_bytes": wire_bytes,
                    "iterations": iterations,
                    "mean_ms": round(fmean(samples), 4),
                    "p50_ms": round(pct(samples, 0.50), 4),
                    "p95_ms": round(pct(samples, 0.95), 4),
                    "min_ms": round(samples[0], 4),
                    "max_ms": round(samples[-1], 4),
                }
            )
    finally:
        sock.close()

    rss, hwm = read_proc_rss_mb()
    return {
        "runtime": "python",
        "target": f"{host}:{port}",
        "auth": auth,
        "rss_mb": round(rss, 3),
        "peak_mb": round(hwm, 3),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--auth", action="store_true")
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--sizes", default="0,64,256,512,1024")
    args = parser.parse_args()
    sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
    out = run_tcp_bench(args.host, args.port, args.auth, args.iterations, sizes)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

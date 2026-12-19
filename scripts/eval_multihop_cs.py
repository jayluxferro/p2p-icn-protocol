#!/usr/bin/env python3
"""Multi-hop Pool Gateway FIB convergence and Zipf Content Store caching benchmark.

Runs across 3 isolated Linux VMs:
  1. Aggregator VM (`--role aggregator`): Hosts N named sensor resources (with
     optional simulated sensor/link read latency), replies to UDP multicast
     DiscoveryRequests with jitter, and serves Levis TCP requests.
  2. Pool Gateway VM (`--role gateway`): Runs bounded LRU FIBTable + ContentStore
     (`C` entries), discovers aggregators via UDP multicast, serves CS hits in
     1 hop, and forwards CS misses to the Aggregator VM over TCP.
  3. Consumer VM (`--role consumer`): Issues Zipf-distributed named content
     requests to the Pool Gateway across CS capacities C in {0, 4, 8, 16, 32}
     and Zipf skew alpha in {0.6, 0.8, 1.0, 1.2}, measuring hit ratio,
     end-to-end RTT, and upstream aggregator traffic reduction.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from statistics import fmean

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from p2p_icn_protocol.builder import build_discovery, build_request, build_response
from p2p_icn_protocol.gateway import ContentStore, FIBTable, PoolGateway
from p2p_icn_protocol.hash import content_hash
from p2p_icn_protocol.protocol import Packet, build_discovery_response

MCAST_GROUP = "239.255.0.1"
MCAST_PORT = 5683
CATALOG_SIZE = 64


CTRL_PREFIX = b"CTRLCMD:"


def send_ctrl(sock: socket.socket, obj: dict) -> dict:
    send_frame(sock, CTRL_PREFIX + json.dumps(obj).encode("utf-8"))
    return json.loads(recv_frame(sock).decode("utf-8"))


def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket) -> bytes:
    (n,) = struct.unpack(">I", recv_exact(sock, 4))
    return recv_exact(sock, n)


def resource_name(idx: int) -> str:
    return f"ndn/campus/building-a/sensor-{idx:03d}/telemetry"


def run_aggregator(tcp_port: int, bind_ip: str, sensor_delay_ms: float) -> None:
    catalog: dict[bytes, str] = {}
    for i in range(CATALOG_SIZE):
        name = resource_name(i)
        catalog[content_hash(name)] = name

    # UDP multicast discovery responder (replies with jitter for matching hashes)
    def mcast_loop() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", MCAST_PORT))
        mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton("0.0.0.0"))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        while True:
            try:
                data, addr = s.recvfrom(4096)
                pkt = Packet.decode_levis(data)
                if pkt.kind != "discovery":
                    continue
                name = catalog.get(pkt.name)
                if name is None:
                    continue
                # Multicast jitter (0.5-2.0 ms) to prevent response implosion
                jitter_ms = pkt.payload.get("jitter_ms", 0.0)
                if jitter_ms > 0:
                    time.sleep(random.uniform(0.0, jitter_ms / 1000.0))
                resp = build_discovery_response(name, [name], seq=pkt.seq)
                resp.payload["endpoint"] = f"{bind_ip}:{tcp_port}"
                resp.finalize()
                s.sendto(resp.encode_levis(), addr)
            except Exception:
                continue

    threading.Thread(target=mcast_loop, daemon=True).start()

    # TCP upstream sensor producer
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", tcp_port))
    srv.listen(32)

    def handle(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                raw = recv_frame(conn)
                pkt = Packet.decode_levis(raw)
                if sensor_delay_ms > 0:
                    time.sleep(sensor_delay_ms / 1000.0)
                name = catalog.get(pkt.name, "ndn/unknown")
                payload_val = f"reading-{pkt.name[:4].hex()}-" + ("v" * 48)
                resp = build_response(
                    name,
                    seq=pkt.seq,
                    data=payload_val,
                    flow_id=pkt.payload.get("flow_id", "f"),
                )
                send_frame(conn, resp.encode_levis())
        except Exception:
            pass
        finally:
            conn.close()

    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def run_gateway(gw_port: int, agg_ip: str, agg_port: int) -> None:
    """Pool Gateway TCP server supporting dynamic CS-size control packets for sweeps."""
    gw = PoolGateway(
        fib=FIBTable(max_entries=1024, default_ttl_s=600.0),
        cs=ContentStore(max_entries=16, default_ttl_s=600.0),
    )

    # Persistent upstream TCP pool to aggregator
    up_lock = threading.Lock()
    up_sock: list[socket.socket | None] = [None]

    def ensure_upstream() -> socket.socket:
        if up_sock[0] is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.connect((agg_ip, agg_port))
            up_sock[0] = s
        return up_sock[0]

    def fetch_upstream(ep: tuple[str, int], ch: bytes, req_pkt: Packet) -> dict:
        with up_lock:
            s = ensure_upstream()
            send_frame(s, req_pkt.encode_levis())
            raw_resp = recv_frame(s)
            resp_pkt = Packet.decode_levis(raw_resp)
            return dict(resp_pkt.payload)

    def discover_n(n_services: int, jitter_ms: float) -> dict:
        gw.fib = FIBTable(max_entries=1024, default_ttl_s=600.0)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.5)
        t0 = time.perf_counter()
        tx_bytes = 0
        rx_bytes = 0
        discovered = 0
        for i in range(n_services):
            name = resource_name(i)
            probe = build_discovery(name, seq=i)
            if jitter_ms > 0:
                probe.payload["jitter_ms"] = jitter_ms
                probe.finalize()
            wire = probe.encode_levis()
            tx_bytes += len(wire)
            t_send = time.perf_counter()
            s.sendto(wire, (MCAST_GROUP, MCAST_PORT))
            try:
                resp_raw, _ = s.recvfrom(4096)
                rx_bytes += len(resp_raw)
                rtt_ms = (time.perf_counter() - t_send) * 1000.0
                rpkt = Packet.decode_levis(resp_raw)
                ep_str = rpkt.payload.get("endpoint", f"{agg_ip}:{agg_port}")
                host, port_s = ep_str.split(":")
                gw.fib.register(rpkt.name, (host, int(port_s)), rtt_ms=rtt_ms)
                discovered += 1
            except socket.timeout:
                pass
        total_ms = (time.perf_counter() - t0) * 1000.0
        s.close()
        return {
            "n_services": n_services,
            "discovered": discovered,
            "total_convergence_ms": round(total_ms, 3),
            "per_service_ms": round(total_ms / max(n_services, 1), 3),
            "tx_bytes": tx_bytes,
            "rx_bytes": rx_bytes,
            "total_bytes": tx_bytes + rx_bytes,
        }

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", gw_port))
    srv.listen(32)

    def handle(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                raw = recv_frame(conn)
                # Control message prefixed with CTRL_PREFIX
                if raw.startswith(CTRL_PREFIX):
                    cmd = json.loads(raw[len(CTRL_PREFIX):].decode("utf-8"))
                    if cmd["cmd"] == "discover":
                        res = discover_n(int(cmd["n"]), float(cmd.get("jitter_ms", 0.0)))
                        send_frame(conn, json.dumps(res).encode("utf-8"))
                    elif cmd["cmd"] == "reset_cs":
                        cap = int(cmd["capacity"])
                        gw.cs = ContentStore(max_entries=cap, default_ttl_s=600.0)
                        gw.upstream_fetches = 0
                        gw.served_from_cache = 0
                        # Ensure all CATALOG_SIZE routes are present in FIB
                        for i in range(CATALOG_SIZE):
                            h = content_hash(resource_name(i))
                            if gw.fib.best_endpoint(h) is None:
                                gw.fib.register(h, (agg_ip, agg_port), rtt_ms=0.5)
                        send_frame(conn, json.dumps({"ok": True, "capacity": cap}).encode("utf-8"))
                    elif cmd["cmd"] == "stats":
                        send_frame(
                            conn,
                            json.dumps(
                                {
                                    "hits": gw.cs.hits,
                                    "misses": gw.cs.misses,
                                    "hit_ratio": round(gw.cs.hit_ratio, 4),
                                    "evictions": gw.cs.evictions,
                                    "upstream_fetches": gw.upstream_fetches,
                                    "served_from_cache": gw.served_from_cache,
                                }
                            ).encode("utf-8"),
                        )
                    continue

                req_pkt = Packet.decode_levis(raw)
                payload, from_cache = gw.resolve_or_fetch(
                    req_pkt.name,
                    lambda ep, ch: fetch_upstream(ep, ch, req_pkt),
                )
                resp = Packet(
                    kind="response",
                    name=req_pkt.name,
                    seq=req_pkt.seq,
                    payload={
                        "data": payload.get("data", ""),
                        "flow_id": req_pkt.payload.get("flow_id", "f"),
                        "cs_hit": from_cache,
                    },
                ).finalize()
                send_frame(conn, resp.encode_levis())
        except Exception:
            pass
        finally:
            conn.close()

    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def zipf_samples(n_catalog: int, alpha: float, count: int, seed: int = 42) -> list[int]:
    rng = random.Random(seed)
    weights = [1.0 / ((k + 1) ** alpha) for k in range(n_catalog)]
    total = sum(weights)
    cdf = []
    acc = 0.0
    for w in weights:
        acc += w / total
        cdf.append(acc)
    out = []
    for _ in range(count):
        u = rng.random()
        lo, hi = 0, n_catalog - 1
        while lo < hi:
            mid = (lo + hi) // 2
            if cdf[mid] < u:
                lo = mid + 1
            else:
                hi = mid
        out.append(lo)
    return out


def run_consumer(gw_ip: str, gw_port: int, queries: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((gw_ip, gw_port))

    # 1. FIB Multicast Discovery Convergence Sweep
    fib_results = []
    for n in [5, 10, 20, 50]:
        res = send_ctrl(s, {"cmd": "discover", "n": n, "jitter_ms": 0.0})
        fib_results.append(res)

    # 2. Zipf Content Store Hit Ratio & Latency Sweep (Catalog = 64 resources)
    cs_results = []
    for alpha in [0.6, 0.8, 1.0, 1.2]:
        seq_indices = zipf_samples(CATALOG_SIZE, alpha, queries, seed=100 + int(alpha * 10))
        for cap in [0, 4, 8, 16, 32]:
            _ = send_ctrl(s, {"cmd": "reset_cs", "capacity": cap})

            rtts_ms = []
            for qi, idx in enumerate(seq_indices):
                name = resource_name(idx)
                req = build_request(name, seq=qi + 1, interest=name, flow_id=f"z-{qi}")
                t0 = time.perf_counter()
                send_frame(s, req.encode_levis())
                _ = Packet.decode_levis(recv_frame(s))
                rtts_ms.append((time.perf_counter() - t0) * 1000.0)

            st = send_ctrl(s, {"cmd": "stats"})
            rtts_sorted = sorted(rtts_ms)
            cs_results.append(
                {
                    "zipf_alpha": alpha,
                    "cs_capacity": cap,
                    "catalog_size": CATALOG_SIZE,
                    "queries": queries,
                    "hit_ratio_pct": round(st["hit_ratio"] * 100.0, 2),
                    "upstream_fetches": st["upstream_fetches"],
                    "upstream_reduction_pct": round((1.0 - st["upstream_fetches"] / queries) * 100.0, 2),
                    "mean_rtt_ms": round(fmean(rtts_ms), 3),
                    "p50_rtt_ms": round(rtts_sorted[int(0.50 * (len(rtts_sorted) - 1))], 3),
                    "p95_rtt_ms": round(rtts_sorted[int(0.95 * (len(rtts_sorted) - 1))], 3),
                }
            )

    s.close()
    print(
        json.dumps(
            {
                "catalog_size": CATALOG_SIZE,
                "queries_per_point": queries,
                "fib_discovery_convergence": fib_results,
                "zipf_cs_caching": cs_results,
            },
            indent=2,
        )
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--role", required=True, choices=["aggregator", "gateway", "consumer"])
    p.add_argument("--port", type=int, default=5690)
    p.add_argument("--bind-ip", default="127.0.0.1")
    p.add_argument("--agg-ip", default="127.0.0.1")
    p.add_argument("--agg-port", type=int, default=5691)
    p.add_argument("--gw-ip", default="127.0.0.1")
    p.add_argument("--gw-port", type=int, default=5690)
    p.add_argument("--sensor-delay-ms", type=float, default=2.0)
    p.add_argument("--queries", type=int, default=300)
    args = p.parse_args()

    if args.role == "aggregator":
        run_aggregator(args.port, args.bind_ip, args.sensor_delay_ms)
    elif args.role == "gateway":
        run_gateway(args.port, args.agg_ip, args.agg_port)
    else:
        run_consumer(args.gw_ip, args.gw_port, args.queries)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Head-to-head containerized baseline benchmark: Levis vs. CoAP (RFC 7252) vs. MQTT 3.1.1 (Mosquitto).

Runs inside hardware-isolated Linux ARM64 containers (1 vCPU, 256 MB RAM) with
zero external Python dependencies:
  - Levis full 3-way flow (Request -> Response -> Ack) with FlowState over TCP and UDP
  - Standard RFC 7252 CoAP Confirmable GET -> Piggybacked ACK/Content over UDP
  - Standard MQTT 3.1.1 QoS 1 request/reply routed through a live Mosquitto broker
  - Controlled stochastic packet-loss (0%, 5%, 10%, 20%) + 15 +/- 5 ms jitter sweep
    comparing Levis FlowState (max_retries=2) against CoAP Confirmable (MAX_RETRANSMIT=2).
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import statistics
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from p2p_icn_protocol.protocol import (
    FlowState,
    Packet,
    build_ack,
    build_request,
    build_response,
)

TOPIC = "ndn/local/sensor/temperature"
TOPIC_PARTS = TOPIC.split("/")


def pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    return s[int((len(s) - 1) * p)]


def summarize(samples_ms: list[float]) -> dict[str, float]:
    s = sorted(samples_ms)
    return {
        "n": len(s),
        "mean_ms": round(statistics.fmean(s), 4),
        "stdev_ms": round(statistics.pstdev(s), 4) if len(s) > 1 else 0.0,
        "p50_ms": round(pct(s, 0.50), 4),
        "p95_ms": round(pct(s, 0.95), 4),
        "p99_ms": round(pct(s, 0.99), 4),
        "min_ms": round(s[0], 4),
        "max_ms": round(s[-1], 4),
    }


def read_proc_rss_mb() -> tuple[float, float]:
    rss = hwm = 0.0
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = float(line.split()[1]) / 1024.0
            elif line.startswith("VmHWM:"):
                hwm = float(line.split()[1]) / 1024.0
    except OSError:
        pass
    return round(rss, 3), round(hwm, 3)


# =============================================================================
# RFC 7252 CoAP minimal binary encoder/decoder (Confirmable GET / ACK 2.05)
# =============================================================================
def encode_coap_option(delta: int, value: bytes) -> bytes:
    if delta >= 13 or len(value) >= 13:
        # Handle option len >= 13 cleanly for URI-Path segments
        if delta < 13 and 13 <= len(value) < 269:
            return bytes([(delta << 4) | 13, len(value) - 13]) + value
        raise ValueError("option encoding limit")
    return bytes([(delta << 4) | len(value)]) + value


def encode_coap_get(msg_id: int, token: bytes, uri_parts: list[str], payload: bytes = b"") -> bytes:
    # Ver=1 (01), Type=CON (00), TKL=len(token), Code=0.01 (GET)
    b0 = (1 << 6) | (0 << 4) | (len(token) & 0x0F)
    hdr = struct.pack("!BBH", b0, 0x01, msg_id & 0xFFFF) + token
    opts = bytearray()
    prev = 0
    for part in uri_parts:
        val = part.encode("utf-8")
        opts.extend(encode_coap_option(11 - prev, val))  # Option 11 = Uri-Path
        prev = 11
    if payload:
        return hdr + bytes(opts) + b"\xFF" + payload
    return hdr + bytes(opts)


def encode_coap_ack_content(msg_id: int, token: bytes, payload: bytes) -> bytes:
    # Ver=1 (01), Type=ACK (10), TKL=len(token), Code=2.05 (0x45 Content)
    b0 = (1 << 6) | (2 << 4) | (len(token) & 0x0F)
    hdr = struct.pack("!BBH", b0, 0x45, msg_id & 0xFFFF) + token
    if payload:
        return hdr + b"\xFF" + payload
    return hdr


def decode_coap_basic(data: bytes) -> tuple[int, int, int, bytes, bytes]:
    b0, code, msg_id = struct.unpack("!BBH", data[:4])
    mtype = (b0 >> 4) & 0x03
    tkl = b0 & 0x0F
    token = data[4 : 4 + tkl]
    idx = 4 + tkl
    # Skip options until 0xFF payload marker or end
    while idx < len(data):
        if data[idx] == 0xFF:
            return mtype, code, msg_id, token, data[idx + 1 :]
        nibble = data[idx]
        idx += 1
        d = (nibble >> 4) & 0x0F
        l = nibble & 0x0F
        if d == 13:
            idx += 1
        elif d == 14:
            idx += 2
        if l == 13:
            l = data[idx] + 13
            idx += 1
        elif l == 14:
            l = struct.unpack("!H", data[idx : idx + 2])[0] + 269
            idx += 2
        idx += l
    return mtype, code, msg_id, token, b""


# =============================================================================
# MQTT 3.1.1 minimal QoS 1 client (speaks directly to Mosquitto broker)
# =============================================================================
def mqtt_encode_rem_len(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def mqtt_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise ConnectionError("MQTT EOF")
        buf.extend(c)
    return bytes(buf)


def mqtt_read_packet(sock: socket.socket) -> tuple[int, bytes]:
    first = mqtt_recv_exact(sock, 1)[0]
    mult = 1
    rem = 0
    while True:
        b = mqtt_recv_exact(sock, 1)[0]
        rem += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            break
        mult *= 128
    body = mqtt_recv_exact(sock, rem) if rem > 0 else b""
    return first, body


def mqtt_connect(host: str, port: int, client_id: str) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    cid = client_id.encode("utf-8")
    vh = b"\x00\x04MQTT\x04\x02\x00\x3C"  # Protocol MQTT 3.1.1, CleanSession, KeepAlive 60
    pl = struct.pack("!H", len(cid)) + cid
    pkt = b"\x10" + mqtt_encode_rem_len(len(vh) + len(pl)) + vh + pl
    sock.sendall(pkt)
    ptype, body = mqtt_read_packet(sock)
    assert ptype == 0x20 and body[1] == 0x00, f"CONNACK failed: {ptype:#x} {body!r}"
    return sock


def mqtt_subscribe(sock: socket.socket, pkt_id: int, topic: str, qos: int = 1) -> None:
    tb = topic.encode("utf-8")
    body = struct.pack("!H", pkt_id) + struct.pack("!H", len(tb)) + tb + bytes([qos])
    sock.sendall(b"\x82" + mqtt_encode_rem_len(len(body)) + body)
    ptype, _ = mqtt_read_packet(sock)
    assert ptype == 0x90, f"SUBACK failed: {ptype:#x}"


def mqtt_publish_qos1(sock: socket.socket, pkt_id: int, topic: str, payload: bytes) -> int:
    tb = topic.encode("utf-8")
    body = struct.pack("!H", len(tb)) + tb + struct.pack("!H", pkt_id & 0xFFFF) + payload
    pkt = b"\x32" + mqtt_encode_rem_len(len(body)) + body  # PUBLISH QoS 1
    sock.sendall(pkt)
    return len(pkt)


def mqtt_send_puback(sock: socket.socket, pkt_id: int) -> None:
    sock.sendall(struct.pack("!BBH", 0x40, 0x02, pkt_id & 0xFFFF))


# =============================================================================
# Servers (CoAP UDP, Levis 3-way TCP, Levis 3-way UDP, MQTT Responder)
# =============================================================================
def run_coap_server(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    while True:
        data, addr = sock.recvfrom(65535)
        _, _, msg_id, token, payload = decode_coap_basic(data)
        reply = encode_coap_ack_content(msg_id, token, payload)
        sock.sendto(reply, addr)


def run_levis_udp_server(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    flows: dict[tuple[str, int], FlowState] = {}
    cached_resp: dict[tuple[str, int], tuple[str, bytes]] = {}
    while True:
        data, addr = sock.recvfrom(65535)
        try:
            pkt = Packet.decode_levis(data)
            fs = flows.setdefault(addr, FlowState(timeout_steps=100, max_retries=10))
            if pkt.kind == "request":
                flow_id = pkt.payload["flow_id"]
                if fs.active_flow_id == flow_id and fs.response_seen and addr in cached_resp and cached_resp[addr][0] == flow_id:
                    # Producer-side idempotent response retransmission when response was lost
                    sock.sendto(cached_resp[addr][1], addr)
                    continue
                if fs.active_flow_id != flow_id or fs.completed or fs.timed_out:
                    fs = FlowState(timeout_steps=100, max_retries=10)
                    flows[addr] = fs
                fs.observe(pkt)
                resp = build_response(TOPIC, pkt.seq, pkt.payload.get("interest", ""), flow_id)
                fs.observe(resp)
                resp_wire = resp.encode_levis()
                cached_resp[addr] = (flow_id, resp_wire)
                sock.sendto(resp_wire, addr)
            elif pkt.kind == "ack":
                fs.observe(pkt)
        except Exception:
            pass


def run_levis_tcp_3way_server(port: int) -> None:
    srv = socket.create_server(("0.0.0.0", port), reuse_port=True)

    def handle(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        fs = FlowState(timeout_steps=100, max_retries=10)
        try:
            while True:
                hdr = mqtt_recv_exact(conn, 4)
                sz = struct.unpack("!I", hdr)[0]
                raw = mqtt_recv_exact(conn, sz)
                pkt = Packet.decode_levis(raw)
                if pkt.kind == "request":
                    flow_id = pkt.payload["flow_id"]
                    fs.observe(pkt)
                    resp = build_response(TOPIC, pkt.seq, pkt.payload.get("interest", ""), flow_id)
                    fs.observe(resp)
                    wire = resp.encode_levis()
                    conn.sendall(struct.pack("!I", len(wire)) + wire)
                elif pkt.kind == "ack":
                    fs.observe(pkt)
        except Exception:
            pass
        finally:
            conn.close()

    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def run_mqtt_responder(broker_host: str, broker_port: int) -> None:
    sock = mqtt_connect(broker_host, broker_port, "levis-mqtt-responder")
    sock.settimeout(None)
    req_topic = TOPIC + "/req"
    resp_topic = TOPIC + "/resp"
    mqtt_subscribe(sock, 1, req_topic, qos=1)
    out_id = 10
    while True:
        ptype, body = mqtt_read_packet(sock)
        if (ptype & 0xF0) == 0x30:  # PUBLISH
            tlen = struct.unpack("!H", body[:2])[0]
            pos = 2 + tlen
            qos = (ptype >> 1) & 0x03
            if qos > 0:
                in_id = struct.unpack("!H", body[pos : pos + 2])[0]
                pos += 2
                mqtt_send_puback(sock, in_id)
            payload = body[pos:]
            out_id = (out_id % 65000) + 1
            mqtt_publish_qos1(sock, out_id, resp_topic, payload)
        # ignore PUBACK (0x40)


# =============================================================================
# Client Benchmarks
# =============================================================================
def bench_coap_udp(host: str, port: int, sizes: list[int], iterations: int) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    results = []
    for sz in sizes:
        payload = b"x" * sz
        # Warmup
        for w in range(10):
            req = encode_coap_get(w + 1, b"\x01\x02", TOPIC_PARTS, payload)
            sock.sendto(req, (host, port))
            sock.recvfrom(65535)

        samples = []
        req_bytes = resp_bytes = 0
        for i in range(iterations):
            t0 = time.perf_counter_ns()
            req = encode_coap_get((i + 100) & 0xFFFF, struct.pack("!H", i & 0xFFFF), TOPIC_PARTS, payload)
            req_bytes = len(req)
            sock.sendto(req, (host, port))
            raw, _ = sock.recvfrom(65535)
            resp_bytes = len(raw)
            _, code, _, _, rdata = decode_coap_basic(raw)
            assert code == 0x45 and len(rdata) == sz
            samples.append((time.perf_counter_ns() - t0) / 1e6)

        row = {"payload_bytes": sz, "req_wire_bytes": req_bytes, "resp_wire_bytes": resp_bytes, "total_wire_bytes": req_bytes + resp_bytes}
        row.update(summarize(samples))
        results.append(row)
    sock.close()
    return {"protocol": "coap_rfc7252_udp_con", "results": results}


def bench_levis_udp_3way(host: str, port: int, sizes: list[int], iterations: int) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    results = []
    for sz in sizes:
        data = "x" * sz
        for w in range(10):
            fid = f"wu-{sz}-{w}"
            req = build_request(TOPIC, w + 1, data, fid)
            sock.sendto(req.encode_levis(), (host, port))
            raw, _ = sock.recvfrom(65535)
            Packet.decode_levis(raw)
            sock.sendto(build_ack(TOPIC, w + 1, fid).encode_levis(), (host, port))

        samples = []
        req_b = resp_b = ack_b = 0
        fs = FlowState(timeout_steps=100, max_retries=2)
        for i in range(iterations):
            fid = f"lu-{sz}-{i}"
            t0 = time.perf_counter_ns()
            req = build_request(TOPIC, i + 1, data, fid)
            fs.observe(req)
            req_wire = req.encode_levis()
            req_b = len(req_wire)
            sock.sendto(req_wire, (host, port))
            raw, _ = sock.recvfrom(65535)
            resp_b = len(raw)
            resp = Packet.decode_levis(raw)
            fs.observe(resp)
            ack = build_ack(TOPIC, i + 1, fid)
            fs.observe(ack)
            ack_wire = ack.encode_levis()
            ack_b = len(ack_wire)
            sock.sendto(ack_wire, (host, port))
            assert fs.completed and resp.payload["data"] == data
            samples.append((time.perf_counter_ns() - t0) / 1e6)

        row = {
            "payload_bytes": sz,
            "req_wire_bytes": req_b,
            "resp_wire_bytes": resp_b,
            "ack_wire_bytes": ack_b,
            "total_wire_bytes": req_b + resp_b + ack_b,
        }
        row.update(summarize(samples))
        results.append(row)
    sock.close()
    return {"protocol": "levis_udp_3way_flowstate", "results": results}


def bench_levis_tcp_3way(host: str, port: int, sizes: list[int], iterations: int) -> dict:
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    results = []
    fs = FlowState(timeout_steps=100, max_retries=2)
    for sz in sizes:
        data = "x" * sz
        for w in range(10):
            fid = f"wt-{sz}-{w}"
            req = build_request(TOPIC, w + 1, data, fid)
            fs.observe(req)
            rw = req.encode_levis()
            sock.sendall(struct.pack("!I", len(rw)) + rw)
            n = struct.unpack("!I", mqtt_recv_exact(sock, 4))[0]
            resp = Packet.decode_levis(mqtt_recv_exact(sock, n))
            fs.observe(resp)
            ack = build_ack(TOPIC, w + 1, fid)
            fs.observe(ack)
            aw = ack.encode_levis()
            sock.sendall(struct.pack("!I", len(aw)) + aw)

        samples = []
        req_b = resp_b = ack_b = 0
        for i in range(iterations):
            fid = f"lt-{sz}-{i}"
            t0 = time.perf_counter_ns()
            req = build_request(TOPIC, i + 1, data, fid)
            fs.observe(req)
            rw = req.encode_levis()
            req_b = len(rw)
            sock.sendall(struct.pack("!I", len(rw)) + rw)
            n = struct.unpack("!I", mqtt_recv_exact(sock, 4))[0]
            raw = mqtt_recv_exact(sock, n)
            resp_b = len(raw)
            resp = Packet.decode_levis(raw)
            fs.observe(resp)
            ack = build_ack(TOPIC, i + 1, fid)
            fs.observe(ack)
            aw = ack.encode_levis()
            ack_b = len(aw)
            sock.sendall(struct.pack("!I", len(aw)) + aw)
            assert fs.completed and resp.payload["data"] == data
            samples.append((time.perf_counter_ns() - t0) / 1e6)

        row = {
            "payload_bytes": sz,
            "req_wire_bytes": req_b,
            "resp_wire_bytes": resp_b,
            "ack_wire_bytes": ack_b,
            "total_wire_bytes": req_b + resp_b + ack_b,
        }
        row.update(summarize(samples))
        results.append(row)
    sock.close()
    return {"protocol": "levis_tcp_3way_flowstate", "results": results}


def bench_mqtt_mosquitto(host: str, port: int, sizes: list[int], iterations: int) -> dict:
    sock = mqtt_connect(host, port, "levis-mqtt-client")
    req_topic = TOPIC + "/req"
    resp_topic = TOPIC + "/resp"
    mqtt_subscribe(sock, 1, resp_topic, qos=1)
    pkt_id = 10
    results = []

    def do_one(payload: bytes) -> tuple[float, int]:
        nonlocal pkt_id
        pkt_id = (pkt_id % 65000) + 1
        t0 = time.perf_counter_ns()
        pub_bytes = mqtt_publish_qos1(sock, pkt_id, req_topic, payload)
        got_puback = False
        got_reply = False
        reply_bytes = 0
        while not (got_puback and got_reply):
            ptype, body = mqtt_read_packet(sock)
            if ptype == 0x40:  # PUBACK
                got_puback = True
            elif (ptype & 0xF0) == 0x30:  # PUBLISH reply
                tlen = struct.unpack("!H", body[:2])[0]
                pos = 2 + tlen
                qos = (ptype >> 1) & 0x03
                if qos > 0:
                    in_id = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2
                    mqtt_send_puback(sock, in_id)
                assert len(body[pos:]) == len(payload)
                reply_bytes = 2 + len(body)
                got_reply = True
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        # Brokered exchange traverses 2 hops each way: client->broker->responder->broker->client (+4 PUBACKs of 4B)
        return dt_ms, pub_bytes + reply_bytes + 8

    for sz in sizes:
        payload = b"x" * sz
        for _ in range(10):
            do_one(payload)

        samples = []
        wire_b = 0
        for _ in range(iterations):
            dt, wb = do_one(payload)
            wire_b = wb
            samples.append(dt)

        row = {"payload_bytes": sz, "client_side_wire_bytes": wire_b, "total_2hop_wire_bytes": wire_b * 2}
        row.update(summarize(samples))
        results.append(row)
    sock.close()
    return {"protocol": "mqtt_311_qos1_mosquitto", "results": results}


# =============================================================================
# Stochastic Wireless Loss & Jitter Sweep (Levis UDP vs CoAP CON UDP)
# =============================================================================
def bench_loss_jitter_sweep(
    host: str,
    levis_udp_port: int,
    coap_port: int,
    loss_rates: list[float],
    flows_per_rate: int = 120,
    base_oneway_ms: float = 7.5,
    jitter_ms: float = 2.5,
    rto_ms: float = 45.0,
) -> dict:
    """Evaluate real UDP delivery over controlled packet drop + simulated Wi-Fi RTT jitter.

    Both protocols use identical retransmission budget (max_retries = 2 -> up to 3 attempts)
    and identical timeout (45 ms) over real cross-container UDP sockets.
    """
    rng = random.Random(20261219)
    out = {"config": {"flows_per_rate": flows_per_rate, "max_retries": 2, "rto_ms": rto_ms, "mean_rtt_ms": 2 * base_oneway_ms, "jitter_ms": 2 * jitter_ms}, "levis_udp": [], "coap_udp": []}

    payload_str = "x" * 64
    payload_bytes = b"x" * 64

    for p_loss in loss_rates:
        # 1. Levis UDP + FlowState (max_retries=2)
        lsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        lsock.settimeout(rto_ms / 1000.0)
        l_ok = 0
        l_latencies = []
        l_pkts = []
        for i in range(flows_per_rate):
            fid = f"loss-{int(p_loss*100)}-{i}"
            fs = FlowState(timeout_steps=100, max_retries=2)
            req = build_request(TOPIC, i + 1, payload_str, fid)
            req_wire = req.encode_levis()
            t0 = time.perf_counter_ns()
            sent_pkts = 0
            completed = False
            for attempt in range(3):  # initial + 2 retries
                fs.observe(req)
                sent_pkts += 1
                # Simulated wireless forward delay + drop
                time.sleep(max(0.001, (base_oneway_ms + rng.uniform(-jitter_ms, jitter_ms)) / 1000.0))
                if rng.random() >= p_loss:
                    lsock.sendto(req_wire, (host, levis_udp_port))
                    try:
                        raw, _ = lsock.recvfrom(65535)
                        # Simulated reverse delay + drop
                        time.sleep(max(0.001, (base_oneway_ms + rng.uniform(-jitter_ms, jitter_ms)) / 1000.0))
                        if rng.random() >= p_loss:
                            resp = Packet.decode_levis(raw)
                            fs.observe(resp)
                            ack = build_ack(TOPIC, i + 1, fid)
                            fs.observe(ack)
                            lsock.sendto(ack.encode_levis(), (host, levis_udp_port))
                            sent_pkts += 2  # resp + ack
                            completed = True
                            break
                    except socket.timeout:
                        pass
                # Wait remaining RTO before retry
                time.sleep(rto_ms / 1000.0)
            if completed:
                l_ok += 1
                l_latencies.append((time.perf_counter_ns() - t0) / 1e6)
                l_pkts.append(sent_pkts)
        lsock.close()
        out["levis_udp"].append({
            "oneway_loss_rate": p_loss,
            "completed": l_ok,
            "total": flows_per_rate,
            "delivery_rate_pct": round(100.0 * l_ok / flows_per_rate, 2),
            "avg_packets": round(statistics.fmean(l_pkts), 2) if l_pkts else None,
            **(summarize(l_latencies) if l_latencies else {}),
        })

        # 2. CoAP Confirmable UDP (MAX_RETRANSMIT=2)
        csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        csock.settimeout(rto_ms / 1000.0)
        c_ok = 0
        c_latencies = []
        c_pkts = []
        for i in range(flows_per_rate):
            req_wire = encode_coap_get((i + 1) & 0xFFFF, struct.pack("!H", i & 0xFFFF), TOPIC_PARTS, payload_bytes)
            t0 = time.perf_counter_ns()
            sent_pkts = 0
            completed = False
            for attempt in range(3):
                sent_pkts += 1
                time.sleep(max(0.001, (base_oneway_ms + rng.uniform(-jitter_ms, jitter_ms)) / 1000.0))
                if rng.random() >= p_loss:
                    csock.sendto(req_wire, (host, coap_port))
                    try:
                        raw, _ = csock.recvfrom(65535)
                        time.sleep(max(0.001, (base_oneway_ms + rng.uniform(-jitter_ms, jitter_ms)) / 1000.0))
                        if rng.random() >= p_loss:
                            _, code, _, _, _ = decode_coap_basic(raw)
                            assert code == 0x45
                            sent_pkts += 1  # piggybacked ACK+Content
                            completed = True
                            break
                    except socket.timeout:
                        pass
                time.sleep(rto_ms / 1000.0)
            if completed:
                c_ok += 1
                c_latencies.append((time.perf_counter_ns() - t0) / 1e6)
                c_pkts.append(sent_pkts)
        csock.close()
        out["coap_udp"].append({
            "oneway_loss_rate": p_loss,
            "completed": c_ok,
            "total": flows_per_rate,
            "delivery_rate_pct": round(100.0 * c_ok / flows_per_rate, 2),
            "avg_packets": round(statistics.fmean(c_pkts), 2) if c_pkts else None,
            **(summarize(c_latencies) if c_latencies else {}),
        })

    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["servers", "mqtt-responder", "client", "loss-sweep"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--levis-tcp-port", type=int, default=5681)
    parser.add_argument("--levis-udp-port", type=int, default=5684)
    parser.add_argument("--coap-port", type=int, default=5685)
    parser.add_argument("--mqtt-port", type=int, default=1883)
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()

    if args.role == "servers":
        threading.Thread(target=run_coap_server, args=(args.coap_port,), daemon=True).start()
        threading.Thread(target=run_levis_udp_server, args=(args.levis_udp_port,), daemon=True).start()
        threading.Thread(target=run_levis_tcp_3way_server, args=(args.levis_tcp_port,), daemon=True).start()
        print("Baseline servers running (Levis TCP/UDP + CoAP UDP)", flush=True)
        while True:
            time.sleep(60)
    elif args.role == "mqtt-responder":
        run_mqtt_responder(args.host, args.mqtt_port)
    elif args.role == "client":
        sizes = [64, 256, 512, 1024]
        out = {
            "levis_udp_3way": bench_levis_udp_3way(args.host, args.levis_udp_port, sizes, args.iterations),
            "levis_tcp_3way": bench_levis_tcp_3way(args.host, args.levis_tcp_port, sizes, args.iterations),
            "coap_udp_con": bench_coap_udp(args.host, args.coap_port, sizes, args.iterations),
            "mqtt_qos1_mosquitto": bench_mqtt_mosquitto(args.host, args.mqtt_port, sizes, args.iterations),
        }
        rss, hwm = read_proc_rss_mb()
        out["client_rss_mb"] = rss
        out["client_peak_mb"] = hwm
        print(json.dumps(out, indent=2))
    elif args.role == "loss-sweep":
        out = bench_loss_jitter_sweep(
            args.host,
            args.levis_udp_port,
            args.coap_port,
            loss_rates=[0.0, 0.05, 0.10, 0.20],
            flows_per_rate=80,
        )
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

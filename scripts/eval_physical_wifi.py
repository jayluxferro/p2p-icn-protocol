#!/usr/bin/env python3
"""Physical IEEE 802.11n hardware testbed benchmark: Levis vs. CoAP vs. MQTT + CS caching.

Designed to run on the IEEE 802.11n AP/Gateway host (CBE-Playground with TP-Link AR9271
ath9k_htc on wlan0 = 10.99.0.1/24) talking over real 2.4 GHz Wi-Fi to a physical
Pycom LoPy4 + Pysense (ESP32, MicroPython) sensor node at --target (default 10.99.0.21).

Zero third-party Python dependencies (stdlib only) so it runs cleanly on any Linux host.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
import hashlib
import json
import math
import os
import random
import re
import signal
import socket
import statistics
import struct
import subprocess
import time
from typing import Any

TOPIC_NAME = "ndn/local/sensor/temperature"
TOPIC_HASH = hashlib.blake2b(TOPIC_NAME.encode("utf-8"), digest_size=28).digest()

MSG_DISCOVERY = 0
MSG_DISCOVERY_RESP = 1
MSG_REQUEST = 2
MSG_RESPONSE = 3
MSG_ACK = 4

MQTT_REQ_TOPIC = b"levis/req/temp"
MQTT_RESP_TOPIC = b"levis/resp/temp"


def internet_checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def encode_levis(msg_type: int, seq_num: int, payload: bytes = b"", seq_len: int = 1) -> bytes:
    hdr = TOPIC_HASH + struct.pack(">BII", msg_type & 0x07, seq_num, seq_len)
    return hdr + struct.pack(">H", internet_checksum16(hdr)) + payload


def decode_levis(wire: bytes) -> tuple[bytes, int, int, int, bytes]:
    if len(wire) < 39:
        raise ValueError("Levis packet too short")
    hdr = wire[:37]
    (csum,) = struct.unpack(">H", wire[37:39])
    if internet_checksum16(hdr) != csum:
        raise ValueError("Levis header checksum mismatch")
    msg_type, seq_num, seq_len = struct.unpack(">BII", wire[28:37])
    return wire[:28], msg_type & 0x07, seq_num, seq_len, wire[39:]


def summarize_ms(samples: list[float]) -> dict[str, float | int]:
    if not samples:
        return {"count": 0}
    s = sorted(samples)
    n = len(s)

    def pct(p: float) -> float:
        idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
        return round(s[idx], 3)

    return {
        "count": n,
        "mean_ms": round(statistics.mean(s), 3),
        "stdev_ms": round(statistics.stdev(s), 3) if n > 1 else 0.0,
        "min_ms": round(s[0], 3),
        "p50_ms": pct(0.50),
        "p95_ms": pct(0.95),
        "p99_ms": pct(0.99),
        "max_ms": round(s[-1], 3),
    }


def read_iw_station(iface: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        info = subprocess.check_output(["iw", "dev", iface, "info"], text=True, stderr=subprocess.DEVNULL)
        out["info_raw"] = info.strip()
        m_ch = re.search(r"channel\s+(\d+)\s+\((\d+)\s+MHz\),\s+width:\s+(\d+\s+MHz)", info)
        if m_ch:
            out["channel"] = int(m_ch.group(1))
            out["freq_mhz"] = int(m_ch.group(2))
            out["width"] = m_ch.group(3)
        m_txp = re.search(r"txpower\s+([0-9.]+)\s+dBm", info)
        if m_txp:
            out["txpower_dbm"] = float(m_txp.group(1))
    except Exception:
        pass

    try:
        dump = subprocess.check_output(["iw", "dev", iface, "station", "dump"], text=True, stderr=subprocess.DEVNULL)
        out["station_raw"] = dump.strip()
        for key, pat in [
            ("station_mac", r"Station\s+([0-9a-f:]+)"),
            ("signal_dbm", r"signal:\s+(-?\d+)"),
            ("signal_avg_dbm", r"signal avg:\s+(-?\d+)"),
            ("tx_bitrate", r"tx bitrate:\s+(.+)"),
            ("rx_bitrate", r"rx bitrate:\s+(.+)"),
            ("rx_bytes", r"rx bytes:\s+(\d+)"),
            ("rx_packets", r"rx packets:\s+(\d+)"),
            ("tx_bytes", r"tx bytes:\s+(\d+)"),
            ("tx_packets", r"tx packets:\s+(\d+)"),
            ("tx_retries", r"tx retries:\s+(\d+)"),
            ("tx_failed", r"tx failed:\s+(\d+)"),
        ]:
            m = re.search(pat, dump)
            if m:
                val = m.group(1).strip()
                out[key] = int(val) if re.fullmatch(r"-?\d+", val) else val
    except Exception:
        pass
    return out


class AirCapture:
    """Lightweight tcpdump wrapper on wlan0 to measure exact over-the-air IP+L2 frame counts & bytes."""

    def __init__(self, iface: str, bpf: str):
        self.iface = iface
        self.bpf = bpf
        self.pcap_path = f"/tmp/levis-cap-{os.getpid()}-{int(time.time()*1000)}.pcap"
        self.proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "AirCapture":
        self.proc = subprocess.Popen(
            ["tcpdump", "-i", self.iface, "-U", "-B", "4096", "-s", "96", "-w", self.pcap_path, self.bpf],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.35)
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is not None:
            time.sleep(0.30)
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=3)
            except Exception:
                self.proc.kill()

    def stats(self) -> dict[str, int]:
        """Parse pcap global+packet headers directly (incl_len / orig_len) without external libs."""
        packets = 0
        total_l2_bytes = 0
        try:
            with open(self.pcap_path, "rb") as f:
                ghdr = f.read(24)
                if len(ghdr) == 24:
                    magic = struct.unpack("<I", ghdr[:4])[0]
                    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
                    while True:
                        phdr = f.read(16)
                        if len(phdr) < 16:
                            break
                        _ts_s, _ts_u, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
                        f.seek(incl_len, os.SEEK_CUR)
                        packets += 1
                        total_l2_bytes += orig_len
        finally:
            try:
                os.remove(self.pcap_path)
            except OSError:
                pass
        return {"wlan_frames": packets, "wlan_l2_bytes": total_l2_bytes}


def make_payload(seq: int, target_bytes: int) -> bytes:
    prefix = f"{seq}|".encode("ascii")
    if len(prefix) >= target_bytes:
        return prefix[:target_bytes]
    return prefix + (b"p" * (target_bytes - len(prefix)))


def bench_levis_discovery(iface: str, target: str, count: int, broadcast: bool) -> dict[str, Any]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if broadcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(1.0)
    dest = ("10.99.0.255" if broadcast else target, 5683)

    rtts: list[float] = []
    sent = 0
    received = 0
    tx_bytes = 0
    rx_bytes = 0
    sample_body = ""

    with AirCapture(iface, f"udp port 5683 and host {target}") as cap:
        for i in range(1, count + 1):
            pkt = encode_levis(MSG_DISCOVERY, i)
            sent += 1
            tx_bytes += len(pkt)
            t0 = time.perf_counter()
            s.sendto(pkt, dest)
            try:
                while True:
                    resp, _addr = s.recvfrom(1500)
                    h, mtype, seq, _slen, body = decode_levis(resp)
                    if mtype == MSG_DISCOVERY_RESP and h == TOPIC_HASH and seq == i:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        received += 1
                        rx_bytes += len(resp)
                        if not sample_body:
                            sample_body = body.decode("utf-8", "replace")
                        break
            except socket.timeout:
                pass
    s.close()
    air = cap.stats()
    return {
        "mode": "broadcast" if broadcast else "unicast",
        "sent": sent,
        "received": received,
        "delivery_ratio": round(received / sent, 4) if sent else 0.0,
        "tx_app_bytes_per_op": round(tx_bytes / sent, 2) if sent else 0.0,
        "rx_app_bytes_per_op": round(rx_bytes / received, 2) if received else 0.0,
        "wlan_frames_per_op": round(air["wlan_frames"] / received, 2) if received else 0.0,
        "wlan_l2_bytes_per_op": round(air["wlan_l2_bytes"] / received, 2) if received else 0.0,
        "sample_response": sample_body,
        "rtt": summarize_ms(rtts),
    }


def bench_levis_udp(iface: str, target: str, payload_bytes: int, warmup: int, count: int) -> dict[str, Any]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    dest = (target, 5684)

    for w in range(warmup):
        pl = make_payload(w, payload_bytes)
        s.sendto(encode_levis(MSG_REQUEST, w + 1, pl), dest)
        try:
            s.recvfrom(1500)
            s.sendto(encode_levis(MSG_ACK, w + 1, b"ok"), dest)
        except socket.timeout:
            pass

    req_resp_rtts: list[float] = []
    full_3way_rtts: list[float] = []
    sent = 0
    received = 0
    app_wire_bytes = 0
    sample_resp = ""

    with AirCapture(iface, f"udp port 5684 and host {target}") as cap:
        for i in range(1, count + 1):
            pl = make_payload(i, payload_bytes)
            req = encode_levis(MSG_REQUEST, i, pl)
            ack = encode_levis(MSG_ACK, i, b"ok")
            sent += 1
            t0 = time.perf_counter()
            s.sendto(req, dest)
            try:
                while True:
                    resp, _addr = s.recvfrom(1500)
                    h, mtype, seq, _slen, body = decode_levis(resp)
                    if mtype == MSG_RESPONSE and h == TOPIC_HASH and seq == i:
                        t_resp = time.perf_counter()
                        s.sendto(ack, dest)
                        t_done = time.perf_counter()
                        req_resp_rtts.append((t_resp - t0) * 1000.0)
                        full_3way_rtts.append((t_done - t0) * 1000.0)
                        received += 1
                        app_wire_bytes += len(req) + len(resp) + len(ack)
                        if not sample_resp:
                            sample_resp = body[:48].decode("utf-8", "replace")
                        break
            except socket.timeout:
                pass
    s.close()
    air = cap.stats()
    return {
        "protocol": "levis_udp_3way",
        "payload_bytes": payload_bytes,
        "sent": sent,
        "received": received,
        "delivery_ratio": round(received / sent, 4) if sent else 0.0,
        "app_bytes_per_txn": round(app_wire_bytes / received, 2) if received else 0.0,
        "wlan_frames_per_txn": round(air["wlan_frames"] / received, 2) if received else 0.0,
        "wlan_l2_bytes_per_txn": round(air["wlan_l2_bytes"] / received, 2) if received else 0.0,
        "sample_sensor_payload": sample_resp,
        "req_resp_rtt": summarize_ms(req_resp_rtts),
        "full_3way_rtt": summarize_ms(full_3way_rtts),
    }


def bench_coap(iface: str, target: str, payload_bytes: int, warmup: int, count: int) -> dict[str, Any]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    dest = (target, 5685)

    def make_coap(mid: int, payload: bytes) -> bytes:
        tok = struct.pack(">I", mid)
        # Ver=1, Type=CON(0), TKL=4; Code=GET(0.01); Uri-Path "temp" (delta=11, len=4 -> 0xB4)
        return struct.pack(">BBH", 0x44, 0x01, mid & 0xFFFF) + tok + b"\xb4temp\xff" + payload

    for w in range(warmup):
        s.sendto(make_coap(w + 1, make_payload(w, payload_bytes)), dest)
        try:
            s.recvfrom(1500)
        except socket.timeout:
            pass

    rtts: list[float] = []
    sent = 0
    received = 0
    app_wire_bytes = 0
    sample_resp = ""

    with AirCapture(iface, f"udp port 5685 and host {target}") as cap:
        for i in range(1, count + 1):
            mid = 1000 + i
            pkt = make_coap(mid, make_payload(i, payload_bytes))
            sent += 1
            t0 = time.perf_counter()
            s.sendto(pkt, dest)
            try:
                while True:
                    resp, _addr = s.recvfrom(1500)
                    if len(resp) >= 8 and struct.unpack(">H", resp[2:4])[0] == (mid & 0xFFFF):
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                        received += 1
                        app_wire_bytes += len(pkt) + len(resp)
                        if not sample_resp:
                            idx = resp.find(b"\xff", 8)
                            body = resp[idx + 1 :] if idx != -1 else resp[8:]
                            sample_resp = body[:48].decode("utf-8", "replace")
                        break
            except socket.timeout:
                pass
    s.close()
    air = cap.stats()
    return {
        "protocol": "coap_con_udp",
        "payload_bytes": payload_bytes,
        "sent": sent,
        "received": received,
        "delivery_ratio": round(received / sent, 4) if sent else 0.0,
        "app_bytes_per_txn": round(app_wire_bytes / received, 2) if received else 0.0,
        "wlan_frames_per_txn": round(air["wlan_frames"] / received, 2) if received else 0.0,
        "wlan_l2_bytes_per_txn": round(air["wlan_l2_bytes"] / received, 2) if received else 0.0,
        "sample_sensor_payload": sample_resp,
        "rtt": summarize_ms(rtts),
    }


def _mqtt_rem_len(n: int) -> bytes:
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


def _mqtt_str(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def _mqtt_recv_packet(sock: socket.socket) -> tuple[int, int, bytes]:
    b0 = sock.recv(1)
    if not b0:
        raise EOFError("MQTT closed")
    ptype = b0[0] >> 4
    flags = b0[0] & 0x0F
    mult = 1
    rem = 0
    while True:
        c = sock.recv(1)
        if not c:
            raise EOFError("MQTT closed")
        rem += (c[0] & 0x7F) * mult
        if (c[0] & 0x80) == 0:
            break
        mult *= 128
    buf = bytearray()
    while len(buf) < rem:
        chunk = sock.recv(rem - len(buf))
        if not chunk:
            raise EOFError("MQTT closed")
        buf.extend(chunk)
    return ptype, flags, bytes(buf)


def bench_mqtt_qos1(iface: str, broker: str, target: str, payload_bytes: int, warmup: int, count: int) -> dict[str, Any]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(3.0)
    s.connect((broker, 1883))

    # CONNECT
    vh = _mqtt_str(b"MQTT") + bytes([4, 2]) + struct.pack(">H", 60)
    pl = _mqtt_str(b"levis-bench-cli")
    s.sendall(b"\x10" + _mqtt_rem_len(len(vh) + len(pl)) + vh + pl)
    pt, _fl, body = _mqtt_recv_packet(s)
    assert pt == 2 and body[1] == 0, f"CONNACK failed: {pt} {body!r}"

    # SUBSCRIBE to levis/resp/temp QoS 1
    vh_sub = struct.pack(">H", 1)
    pl_sub = _mqtt_str(MQTT_RESP_TOPIC) + b"\x01"
    s.sendall(b"\x82" + _mqtt_rem_len(len(vh_sub) + len(pl_sub)) + vh_sub + pl_sub)
    pt, _fl, _body = _mqtt_recv_packet(s)
    assert pt == 9, f"SUBACK failed: {pt}"

    def roundtrip(seq: int, pid: int, payload: bytes) -> tuple[float, int, str]:
        vh_pub = _mqtt_str(MQTT_REQ_TOPIC) + struct.pack(">H", pid)
        pub_pkt = b"\x32" + _mqtt_rem_len(len(vh_pub) + len(payload)) + vh_pub + payload
        wire_bytes = len(pub_pkt)
        t0 = time.perf_counter()
        s.sendall(pub_pkt)
        got_puback = False
        got_resp = False
        resp_sample = ""
        expect_prefix = f"{seq}|".encode("ascii")
        while not (got_puback and got_resp):
            pt, fl, body = _mqtt_recv_packet(s)
            if pt == 4:  # PUBACK for our request
                wire_bytes += 4
                got_puback = True
            elif pt == 3:  # PUBLISH from LoPy4 via Mosquitto
                qos = (fl >> 1) & 0x03
                tlen = (body[0] << 8) | body[1]
                pos = 2 + tlen
                rpid = 0
                if qos > 0:
                    rpid = (body[pos] << 8) | body[pos + 1]
                    pos += 2
                    s.sendall(b"\x40\x02" + struct.pack(">H", rpid))
                    wire_bytes += 4
                rpl = body[pos:]
                wire_bytes += 2 + len(body)
                if rpl.startswith(expect_prefix):
                    resp_sample = rpl[:48].decode("utf-8", "replace")
                    got_resp = True
        dt = (time.perf_counter() - t0) * 1000.0
        return dt, wire_bytes, resp_sample

    pid = 10
    for w in range(warmup):
        pid = (pid % 60000) + 1
        roundtrip(9000 + w, pid, make_payload(9000 + w, payload_bytes))

    rtts: list[float] = []
    sent = 0
    received = 0
    app_wire_bytes = 0
    sample_resp = ""

    with AirCapture(iface, f"tcp port 1883 and host {target}") as cap:
        for i in range(1, count + 1):
            pid = (pid % 60000) + 1
            sent += 1
            try:
                dt, wbytes, sample = roundtrip(i, pid, make_payload(i, payload_bytes))
                rtts.append(dt)
                received += 1
                app_wire_bytes += wbytes
                if not sample_resp:
                    sample_resp = sample
            except Exception:
                break

    try:
        s.sendall(b"\xe0\x00")
    except Exception:
        pass
    s.close()
    air = cap.stats()
    return {
        "protocol": "mqtt_311_qos1",
        "payload_bytes": payload_bytes,
        "sent": sent,
        "received": received,
        "delivery_ratio": round(received / sent, 4) if sent else 0.0,
        "app_bytes_per_txn_client_broker": round(app_wire_bytes / received, 2) if received else 0.0,
        "wlan_frames_per_txn": round(air["wlan_frames"] / received, 2) if received else 0.0,
        "wlan_l2_bytes_per_txn": round(air["wlan_l2_bytes"] / received, 2) if received else 0.0,
        "sample_sensor_payload": sample_resp,
        "rtt": summarize_ms(rtts),
    }


def bench_wifi_content_store(
    iface: str, target: str, num_requests: int = 200, num_topics: int = 16, cs_capacity: int = 8, zipf_s: float = 1.0
) -> dict[str, Any]:
    """Measure real IEEE 802.11n latency & radio airtime saved by Gateway LRU Content Store."""
    rng = random.Random(20261219)
    weights = [1.0 / ((k + 1) ** zipf_s) for k in range(num_topics)]
    total_w = sum(weights)
    cdf = []
    acc = 0.0
    for w in weights:
        acc += w / total_w
        cdf.append(acc)

    def sample_topic() -> int:
        u = rng.random()
        for idx, c in enumerate(cdf):
            if u <= c:
                return idx
        return num_topics - 1

    workload = [sample_topic() for _ in range(num_requests)]

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    dest = (target, 5684)

    def fetch_over_wifi(seq: int) -> bytes:
        req = encode_levis(MSG_REQUEST, seq, make_payload(seq, 64))
        s.sendto(req, dest)
        while True:
            resp, _ = s.recvfrom(1500)
            h, mtype, rseq, _sl, body = decode_levis(resp)
            if mtype == MSG_RESPONSE and h == TOPIC_HASH and rseq == seq:
                s.sendto(encode_levis(MSG_ACK, seq, b"ok"), dest)
                return body

    # 1. Baseline: Uncached (every request hits physical LoPy4 over 802.11n)
    uncached_rtts: list[float] = []
    with AirCapture(iface, f"udp port 5684 and host {target}") as cap_uncached:
        for i, _t in enumerate(workload, 1):
            t0 = time.perf_counter()
            fetch_over_wifi(i)
            uncached_rtts.append((time.perf_counter() - t0) * 1000.0)
    air_uncached = cap_uncached.stats()

    # 2. Cached: Pool Gateway LRU Content Store (capacity=8, TTL=60s)
    cache: OrderedDict[int, tuple[float, bytes]] = OrderedDict()
    cached_all_rtts: list[float] = []
    hit_rtts: list[float] = []
    miss_rtts: list[float] = []
    hits = 0
    misses = 0

    with AirCapture(iface, f"udp port 5684 and host {target}") as cap_cached:
        for i, topic_id in enumerate(workload, 1001):
            t0 = time.perf_counter()
            entry = cache.get(topic_id)
            if entry is not None and (time.monotonic() - entry[0]) < 60.0:
                cache.move_to_end(topic_id)
                _val = entry[1]
                dt = (time.perf_counter() - t0) * 1000.0
                hits += 1
                hit_rtts.append(dt)
                cached_all_rtts.append(dt)
            else:
                val = fetch_over_wifi(i)
                cache[topic_id] = (time.monotonic(), val)
                cache.move_to_end(topic_id)
                while len(cache) > cs_capacity:
                    cache.popitem(last=False)
                dt = (time.perf_counter() - t0) * 1000.0
                misses += 1
                miss_rtts.append(dt)
                cached_all_rtts.append(dt)
    air_cached = cap_cached.stats()
    s.close()

    uncached_mean = statistics.mean(uncached_rtts)
    cached_mean = statistics.mean(cached_all_rtts)
    return {
        "requests": num_requests,
        "topics": num_topics,
        "zipf_s": zipf_s,
        "cs_capacity": cs_capacity,
        "hits": hits,
        "misses": misses,
        "hit_ratio": round(hits / num_requests, 4),
        "uncached_rtt": summarize_ms(uncached_rtts),
        "cached_overall_rtt": summarize_ms(cached_all_rtts),
        "cache_hit_rtt": summarize_ms(hit_rtts),
        "cache_miss_wifi_rtt": summarize_ms(miss_rtts),
        "mean_rtt_reduction_pct": round((1.0 - cached_mean / uncached_mean) * 100.0, 2),
        "uncached_wlan": air_uncached,
        "cached_wlan": air_cached,
        "wlan_bytes_saved_pct": round(
            (1.0 - air_cached["wlan_l2_bytes"] / max(1, air_uncached["wlan_l2_bytes"])) * 100.0, 2
        ),
        "wlan_frames_saved_pct": round(
            (1.0 - air_cached["wlan_frames"] / max(1, air_uncached["wlan_frames"])) * 100.0, 2
        ),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Physical IEEE 802.11n Levis vs CoAP vs MQTT benchmark")
    ap.add_argument("--iface", default="wlan0")
    ap.add_argument("--broker", default="10.99.0.1")
    ap.add_argument("--target", default="10.99.0.21")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=10)
    ap.add_argument("--discovery-count", type=int, default=50)
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    st_before = read_iw_station(args.iface)

    result: dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "testbed": {
            "ap_host": "CBE-Playground (Linux aarch64, TP-Link AR9271 ath9k_htc)",
            "sensor_node": "Pycom LoPy4 + Pysense (ESP32 Xtensa LX6, MicroPython 1.20.2.r0, SI7006A20)",
            "iface": args.iface,
            "ap_ip": args.broker,
            "sensor_ip": args.target,
        },
        "radio_before": st_before,
        "discovery": {
            "broadcast": bench_levis_discovery(args.iface, args.target, args.discovery_count, broadcast=True),
            "unicast": bench_levis_discovery(args.iface, args.target, args.discovery_count, broadcast=False),
        },
        "protocols": [],
    }

    for psize in (64, 256, 512):
        result["protocols"].append(bench_levis_udp(args.iface, args.target, psize, args.warmup, args.count))
        result["protocols"].append(bench_coap(args.iface, args.target, psize, args.warmup, args.count))
        result["protocols"].append(bench_mqtt_qos1(args.iface, args.broker, args.target, psize, args.warmup, args.count))

    result["wifi_content_store"] = bench_wifi_content_store(args.iface, args.target)
    result["radio_after"] = read_iw_station(args.iface)

    text = json.dumps(result, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()

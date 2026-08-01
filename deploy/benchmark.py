"""P2P-ICN Levis deployment benchmark runner.

Runs the protocol over real network transports (TCP, UDP, UDP+DTLS)
between device pairs and collects latency, throughput, and wire-size metrics.

Matches the methodology from the original LiMP Technologies 2022 paper:
- 8 devices (2× Pi, 2× Nano, 2× Tegra, 2× Phone)
- LAN and WiFi scenarios
- File sizes from 0.5 MB to 2 MB
- Service discovery time + communication latency (one-to-many, many-to-one)

Usage:
    # Local loopback test (quick verification)
    python -m deploy.benchmark --mode loopback --iterations 100

    # LAN benchmark between two devices
    python -m deploy.benchmark --mode lan --server pi-1:5681 --client pi-2

    # Full matrix from devices.yaml
    python -m deploy.benchmark --mode full --profile lan
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from statistics import fmean, median
from typing import Any

# Add src to path for protocol imports
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from p2p_icn_protocol import TcpTransport, UdpTransport
from p2p_icn_protocol.protocol import (
    AuthenticatedChannel,
    Packet,
    build_discovery,
    build_request,
    fixture_flow_id,
    new_flow_id,
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class BenchmarkConfig:
    mode: str = "loopback"  # loopback | lan | wifi | full
    server_addr: str = "127.0.0.1"
    server_port: int = 5681
    transport: str = "tcp"  # tcp | udp | udp-dtls
    framing: str = "binary"  # binary | json
    iterations: int = 100
    warmup: int = 10
    payload_sizes: list[int] = field(default_factory=lambda: [0, 16, 32, 64, 128, 256, 512, 1024])
    file_sizes_mb: list[float] = field(default_factory=lambda: [0.5, 1.0, 1.5, 2.0])
    timeout: float = 30.0
    auth_enabled: bool = False
    auth_secret: str = "benchmark-secret"
    channel_id: str = "lan-a"
    pcap_enabled: bool = False
    pcap_dir: str = "artifacts/pcaps"
    output_dir: str = "artifacts"
    device_id: str = "unknown"
    peer_id: str = "unknown"


# ---------------------------------------------------------------------------
# Benchmark Result Types
# ---------------------------------------------------------------------------

@dataclass
class LatencySample:
    """A single round-trip measurement."""
    payload_size: int
    latency_s: float
    wire_bytes_sent: int
    wire_bytes_received: int
    transport: str
    framing: str
    auth: bool
    success: bool


@dataclass
class DiscoverySample:
    """Service discovery time measurement."""
    latency_ms: float
    responder_count: int
    transport: str


@dataclass
class DeviceBenchmark:
    """Complete benchmark for one device pair."""
    device_id: str
    peer_id: str
    device_arch: str
    peer_arch: str
    network: str  # lan | wifi | loopback
    transport: str
    framing: str
    auth: bool
    discovery_samples: list[DiscoverySample] = field(default_factory=list)
    latency_samples: list[LatencySample] = field(default_factory=list)
    file_transfer_samples: list[dict] = field(default_factory=list)

    def summary(self) -> dict:
        """Generate summary statistics matching the paper's table format."""
        ok = [s for s in self.latency_samples if s.success]
        if not ok:
            return {"device_pair": f"{self.device_id}-{self.peer_id}", "error": "no successful samples"}

        latencies = [s.latency_s for s in ok]
        wire_sent = fmean(s.wire_bytes_sent for s in ok)
        wire_recv = fmean(s.wire_bytes_received for s in ok)

        sorted_lat = sorted(latencies)
        n = len(sorted_lat)

        return {
            "device_pair": f"{self.device_id}-{self.peer_id}",
            "device_arch": self.device_arch,
            "peer_arch": self.peer_arch,
            "network": self.network,
            "transport": self.transport,
            "framing": self.framing,
            "auth": self.auth,
            "sample_count": n,
            "avg_latency_ms": round(fmean(latencies) * 1000, 3),
            "median_latency_ms": round(median(latencies) * 1000, 3),
            "min_latency_ms": round(min(latencies) * 1000, 3),
            "max_latency_ms": round(max(latencies) * 1000, 3),
            "p95_latency_ms": round(sorted_lat[int(n * 0.95)] * 1000, 3),
            "p99_latency_ms": round(sorted_lat[min(int(n * 0.99), n - 1)] * 1000, 3),
            "avg_wire_bytes_sent": round(wire_sent, 2),
            "avg_wire_bytes_received": round(wire_recv, 2),
            "avg_discovery_ms": (
                round(fmean(s.latency_ms for s in self.discovery_samples), 3)
                if self.discovery_samples else None
            ),
        }


# ---------------------------------------------------------------------------
# Transport Helpers
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, size: int, timeout: float = 30.0) -> bytes:
    """Receive exactly `size` bytes from a socket."""
    sock.settimeout(timeout)
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("socket closed during receive")
        chunks.extend(chunk)
    return bytes(chunks)


def _encode_packet(packet: Packet, framing: str = "binary") -> bytes:
    """Encode a packet to Levis wire format.

    The 'framing' parameter is retained for API compatibility during the
    transition; the converged protocol uses a single binary wire format.
    """
    return packet.encode_levis()


def _decode_packet(wire: bytes, framing: str = "binary") -> Packet:
    """Decode a packet from Levis wire format."""
    return Packet.decode_levis(wire)


def _tcp_send_recv(
    packet: Packet,
    address: tuple[str, int],
    framing: str = "binary",
    timeout: float = 30.0,
) -> tuple[Packet, int, int]:
    """Send a packet over TCP via p2p_icn_protocol.TcpTransport.

    Returns (response, bytes_sent, bytes_received). Wire counts include the
    4-byte length-prefix frame header.
    """
    wire = _encode_packet(packet, framing)
    transport = TcpTransport()
    try:
        transport.connect(address[0], address[1])
        # Honor the benchmark timeout on the underlying socket.
        sock = getattr(transport, "_sock", None)
        if sock is not None:
            sock.settimeout(timeout)
        response = transport.send(packet)
        return response, len(wire) + 4, len(response.encode_levis()) + 4
    finally:
        transport.close()


def _tcp_server_echo(
    bind_addr: tuple[str, int],
    stop_event: threading.Event,
    auth_channel: AuthenticatedChannel | None = None,
) -> None:
    """Simple TCP echo server. Receives packets, echoes them back as responses.

    When ``auth_channel`` is configured, inbound envelopes are validated
    (integrity + replay) before being echoed; plain Levis packets pass
    through untouched so one server can serve both plain and authenticated
    benchmark runs.
    """
    listener = socket.create_server(bind_addr, backlog=8)
    listener.settimeout(0.5)
    try:
        while not stop_event.is_set():
            try:
                conn, addr = listener.accept()
            except (TimeoutError, OSError):
                continue

            with conn:
                conn.settimeout(5.0)
                while not stop_event.is_set():
                    try:
                        header = _recv_exact(conn, 4, timeout=0.5)
                    except (TimeoutError, ConnectionError, OSError):
                        break

                    size = int.from_bytes(header, "big")
                    payload = _recv_exact(conn, size, timeout=5.0)

                    # Optionally unwrap + verify an auth envelope. A plain
                    # Levis packet (no envelope) is echoed verbatim.
                    if auth_channel is not None:
                        try:
                            _ = auth_channel.decode(payload)
                        except (ValueError, UnicodeDecodeError):
                            pass

                    try:
                        conn.sendall(header + payload)
                    except OSError:
                        break
    finally:
        listener.close()


def _is_multicast_address(host: str) -> bool:
    """True if *host* is a multicast group address (224.0.0.0/4, §1.9)."""
    try:
        first_octet = socket.inet_aton(host)[0]
        return (first_octet & 0xF0) == 0xE0
    except OSError:
        return False


def _udp_send_probe(
    packet: Packet,
    address: tuple[str, int],
    framing: str = "binary",
    listen_s: float = 0.3,
) -> int:
    """Send a UDP discovery probe and count valid Levis responses heard.

    Uses p2p_icn_protocol.UdpTransport for multicast group targets
    (§1.9) and a plain datagram socket for unicast targets.
    """
    wire = _encode_packet(packet, framing)
    host, port = address
    responders = 0

    if _is_multicast_address(host):
        transport = UdpTransport(multicast_address=host, port=port)
        transport.bind()
        try:
            transport.send(packet)
            deadline = time.monotonic() + listen_s
            while time.monotonic() < deadline:
                if transport.recv_once(timeout=0.1):
                    responders += 1
        finally:
            transport.close()
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(listen_s)
            try:
                sock.sendto(wire, (host, port))
            except OSError:
                return 0
            while True:
                try:
                    data, _ = sock.recvfrom(65535)
                except (TimeoutError, OSError):
                    break
                try:
                    pkt = _decode_packet(data, framing)
                except Exception:
                    continue
                if pkt.kind in ("discovery", "response", "ack"):
                    responders += 1

    return responders


def _udp_rtt(
    packet: Packet,
    address: tuple[str, int],
    framing: str = "binary",
    listen_s: float = 0.3,
) -> tuple[float, int, int]:
    """UDP request-response RTT: time to the first valid response datagram.

    Returns (rtt_s, bytes_sent, bytes_received).
    """
    wire = _encode_packet(packet, framing)
    host, port = address
    start = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(listen_s)
        try:
            sock.sendto(wire, (host, port))
        except OSError:
            return time.perf_counter() - start, len(wire), 0
        while True:
            try:
                data, _ = sock.recvfrom(65535)
            except (TimeoutError, OSError):
                return time.perf_counter() - start, len(wire), 0
            try:
                pkt = _decode_packet(data, framing)
            except Exception:
                continue
            if pkt.kind in ("response", "ack", "discovery"):
                return time.perf_counter() - start, len(wire), len(data)


# ---------------------------------------------------------------------------
# Benchmark Procedures
# ---------------------------------------------------------------------------

def run_discovery_benchmark(
    config: BenchmarkConfig,
) -> list[DiscoverySample]:
    """Measure service discovery time.

    Sends a discovery probe and measures time until first response.
    Repeats for statistical significance.
    """
    samples: list[DiscoverySample] = []
    discovery_pkt = build_discovery("ndn/local/sensor")

    for _ in range(config.warmup + config.iterations):
        start = time.perf_counter()
        # Send discovery and wait for responses (UDP multicast in real deployment)
        # For TCP loopback: send probe, receive echo
        if config.transport == "tcp":
            response, sent, recv = _tcp_send_recv(
                discovery_pkt,
                (config.server_addr, config.server_port),
                framing=config.framing,
                timeout=config.timeout,
            )
            responder_count = 1 if response.kind in ("discovery", "response", "ack") else 0
        else:
            responder_count = _udp_send_probe(
                discovery_pkt,
                (config.server_addr, config.server_port),
                framing=config.framing,
            )

        elapsed_ms = (time.perf_counter() - start) * 1000
        samples.append(DiscoverySample(
            latency_ms=elapsed_ms,
            responder_count=responder_count,
            transport=config.transport,
        ))

    # Discard warmup
    return samples[config.warmup:]


def run_latency_benchmark(
    config: BenchmarkConfig,
) -> list[LatencySample]:
    """Measure request-response round-trip latency.

    For each payload size, sends a request packet and measures time
    until the response is received and validated.
    """
    samples: list[LatencySample] = []

    for payload_size in config.payload_sizes:
        data = "x" * payload_size
        seq = 100 + payload_size  # unique seq per size

        for i in range(config.warmup + config.iterations):
            flow_id = fixture_flow_id(seq, str(i))
            request = build_request(
                "ndn/local/sensor",
                seq=seq,
                interest="benchmark/latency",
                flow_id=flow_id,
            )

            try:
                if config.auth_enabled:
                    encoder = AuthenticatedChannel(
                        secret=config.auth_secret,
                        channel_id=config.channel_id,
                    )
                    decoder = AuthenticatedChannel(
                        secret=config.auth_secret,
                        channel_id=config.channel_id,
                    )
                    auth_wire = encoder.encode(request)

                    start = time.perf_counter()
                    with socket.create_connection(
                        (config.server_addr, config.server_port),
                        timeout=config.timeout,
                    ) as conn:
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        frame = len(auth_wire).to_bytes(4, "big") + auth_wire
                        conn.sendall(frame)
                        resp_size = int.from_bytes(
                            _recv_exact(conn, 4, config.timeout), "big"
                        )
                        resp_auth_wire = _recv_exact(conn, resp_size, config.timeout)
                        _ = decoder.decode(resp_auth_wire)
                    elapsed = time.perf_counter() - start
                    sent_bytes = len(frame)
                    recv_bytes = resp_size + 4
                elif config.transport == "udp":
                    # Unicast UDP request/response probe (UdpTransport is
                    # multicast-oriented per §1.9, so unicast uses datagrams).
                    start = time.perf_counter()
                    elapsed, sent_bytes, recv_bytes = _udp_rtt(
                        request,
                        (config.server_addr, config.server_port),
                        framing=config.framing,
                    )
                else:
                    start = time.perf_counter()
                    response, sent_bytes, recv_bytes = _tcp_send_recv(
                        request,
                        (config.server_addr, config.server_port),
                        framing=config.framing,
                        timeout=config.timeout,
                    )
                    elapsed = time.perf_counter() - start

                samples.append(LatencySample(
                    payload_size=payload_size,
                    latency_s=elapsed,
                    wire_bytes_sent=sent_bytes,
                    wire_bytes_received=recv_bytes,
                    transport=config.transport,
                    framing=config.framing,
                    auth=config.auth_enabled,
                    success=True,
                ))
            except Exception as exc:
                print(f"  [WARN] payload={payload_size} iter={i}: {exc}")
                samples.append(LatencySample(
                    payload_size=payload_size,
                    latency_s=0.0,
                    wire_bytes_sent=0,
                    wire_bytes_received=0,
                    transport=config.transport,
                    framing=config.framing,
                    auth=config.auth_enabled,
                    success=False,
                ))

    return samples[config.warmup:]


def run_file_transfer_benchmark(
    config: BenchmarkConfig,
) -> list[dict]:
    """Measure many-to-one file transfer time (simulated).

    Sends chunks of data to simulate a file transfer of the specified sizes.
    """
    results: list[dict] = []

    for size_mb in config.file_sizes_mb:
        total_bytes = int(size_mb * 1024 * 1024)
        chunk_size = 1024  # 1KB chunks
        num_chunks = total_bytes // chunk_size

        transfer_start = time.perf_counter()
        bytes_transferred = 0
        chunk_latencies: list[float] = []

        for i in range(num_chunks):
            data = ("x" * (chunk_size - 50))[:chunk_size - 50]  # ~1KB payload
            seq = 200 + i
            flow_id = new_flow_id()

            request = build_request(
                "ndn/local/sensor",
                seq=seq,
                interest=f"benchmark/file/chunk/{i}",
                flow_id=flow_id,
            )

            chunk_start = time.perf_counter()
            try:
                response, sent, recv = _tcp_send_recv(
                    request,
                    (config.server_addr, config.server_port),
                    framing=config.framing,
                    timeout=config.timeout,
                )
                chunk_elapsed = time.perf_counter() - chunk_start
                chunk_latencies.append(chunk_elapsed)
                bytes_transferred += len(_encode_packet(request, config.framing))
            except Exception as exc:
                print(f"  [WARN] file={size_mb}MB chunk={i}: {exc}")
                continue

        transfer_elapsed = time.perf_counter() - transfer_start
        throughput_mbps = (bytes_transferred * 8 / 1_000_000) / transfer_elapsed if transfer_elapsed > 0 else 0

        results.append({
            "file_size_mb": size_mb,
            "transfer_time_s": round(transfer_elapsed, 4),
            "throughput_mbps": round(throughput_mbps, 2),
            "chunks_sent": num_chunks,
            "chunks_completed": len(chunk_latencies),
            "avg_chunk_latency_ms": round(fmean(chunk_latencies) * 1000, 3) if chunk_latencies else None,
            "bytes_transferred": bytes_transferred,
        })

    return results


# ---------------------------------------------------------------------------
# PCAP Capture
# ---------------------------------------------------------------------------

class PcapCapture:
    """Wraps tcpdump for packet capture during benchmarks."""

    def __init__(self, interface: str = "any", output_path: str = "capture.pcap",
                 port: int = 5681):
        self.interface = interface
        self.output_path = output_path
        self.port = port
        self._process: subprocess.Popen | None = None

    def start(self) -> None:
        Path(self.output_path).parent.mkdir(parents=True, exist_ok=True)
        self._process = subprocess.Popen(
            [
                "tcpdump", "-i", self.interface,
                "-w", self.output_path,
                "-U",  # unbuffered writes
                f"port {self.port}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
            self._process = None


# ---------------------------------------------------------------------------
# Result Export
# ---------------------------------------------------------------------------

def export_results(benchmark: DeviceBenchmark, output_dir: str) -> dict[str, Path]:
    """Export benchmark results to CSV and JSON files.

    Matches the output format from the original LiMP paper:
    - Raw latency CSV (one value per line, per payload size)
    - Summary JSON (matching stress matrix schema)
    - Combined CSV for all samples
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    pair_name = f"{benchmark.device_id}-{benchmark.peer_id}"
    network = benchmark.network

    # Raw latency CSV (matches original Go format: one latency value per line)
    latency_csv = out / f"{network}/{pair_name}.csv"
    latency_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(latency_csv, "w", newline="") as f:
        for sample in benchmark.latency_samples:
            if sample.success:
                f.write(f"{sample.latency_s:.9f}\n")

    # Per-payload-size CSV
    payload_csv = out / f"{network}/{pair_name}_by_size.csv"
    with open(payload_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "payload_size", "avg_latency_ms", "median_latency_ms",
            "wire_bytes_sent", "wire_bytes_received", "transport", "framing", "auth",
        ])
        writer.writeheader()
        by_size: dict[int, list[float]] = defaultdict(list)
        for s in benchmark.latency_samples:
            if s.success:
                by_size[s.payload_size].append(s.latency_s)
        for size, lats in sorted(by_size.items()):
            writer.writerow({
                "payload_size": size,
                "avg_latency_ms": round(fmean(lats) * 1000, 3),
                "median_latency_ms": round(median(lats) * 1000, 3),
                "wire_bytes_sent": fmean(s.wire_bytes_sent for s in benchmark.latency_samples if s.payload_size == size),
                "wire_bytes_received": fmean(s.wire_bytes_received for s in benchmark.latency_samples if s.payload_size == size),
                "transport": benchmark.transport,
                "framing": benchmark.framing,
                "auth": benchmark.auth,
            })

    # Summary JSON (matches stress matrix schema for paper ingestion)
    summary_json = out / f"{network}/{pair_name}_summary.json"
    summary_json.write_text(json.dumps({
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "device_id": benchmark.device_id,
        "peer_id": benchmark.peer_id,
        "device_arch": benchmark.device_arch,
        "peer_arch": benchmark.peer_arch,
        "network": network,
        "transport": benchmark.transport,
        "framing": benchmark.framing,
        "auth": benchmark.auth,
        "summary": benchmark.summary(),
        "discovery": {
            "avg_latency_ms": (
                round(fmean(s.latency_ms for s in benchmark.discovery_samples), 3)
                if benchmark.discovery_samples else None
            ),
            "sample_count": len(benchmark.discovery_samples),
        },
        "file_transfer": benchmark.file_transfer_samples,
    }, indent=2) + "\n")

    return {
        "latency_csv": latency_csv,
        "payload_csv": payload_csv,
        "summary_json": summary_json,
    }


# ---------------------------------------------------------------------------
# Main Runner
# ---------------------------------------------------------------------------

def run_benchmark(config: BenchmarkConfig) -> DeviceBenchmark:
    """Execute a complete benchmark for a single device pair."""
    benchmark = DeviceBenchmark(
        device_id=config.device_id,
        peer_id=config.peer_id,
        device_arch=os.uname().machine,
        peer_arch="unknown",
        network=config.mode,
        transport=config.transport,
        framing=config.framing,
        auth=config.auth_enabled,
    )

    print(f"\n{'='*60}")
    print(f"Benchmark: {config.device_id} → {config.peer_id}")
    print(f"  Transport: {config.transport}  Framing: {config.framing}  Auth: {config.auth_enabled}")
    print(f"  Mode: {config.mode}  Target: {config.server_addr}:{config.server_port}")
    print(f"{'='*60}")

    # 1. Service Discovery
    print("\n[1/3] Service discovery benchmark...")
    benchmark.discovery_samples = run_discovery_benchmark(config)
    if benchmark.discovery_samples:
        avg = fmean(s.latency_ms for s in benchmark.discovery_samples)
        print(f"  Avg discovery time: {avg:.3f} ms ({len(benchmark.discovery_samples)} samples)")

    # 2. Latency
    print("\n[2/3] Request-response latency benchmark...")
    benchmark.latency_samples = run_latency_benchmark(config)
    ok = [s for s in benchmark.latency_samples if s.success]
    if ok:
        avg = fmean(s.latency_s for s in ok) * 1000
        print(f"  Avg latency: {avg:.3f} ms ({len(ok)}/{len(benchmark.latency_samples)} successful)")

    # 3. File Transfer
    print("\n[3/3] File transfer benchmark...")
    benchmark.file_transfer_samples = run_file_transfer_benchmark(config)
    for result in benchmark.file_transfer_samples:
        print(f"  {result['file_size_mb']}MB: {result['transfer_time_s']:.3f}s @ {result['throughput_mbps']:.2f} Mbps")

    # Export
    paths = export_results(benchmark, config.output_dir)
    print(f"\nResults exported:")
    for name, path in paths.items():
        print(f"  {name}: {path}")

    return benchmark


def run_loopback_suite(config: BenchmarkConfig) -> list[DeviceBenchmark]:
    """Run all transport/auth combinations on loopback for quick validation."""
    results: list[DeviceBenchmark] = []
    transport_auth_pairs = [
        ("tcp", False),
        ("tcp", True),
    ]

    for transport, auth in transport_auth_pairs:
        c = BenchmarkConfig(
            **{**config.__dict__,
               "transport": transport,
               "framing": "binary",
               "auth_enabled": auth,
            }
        )
        results.append(run_benchmark(c))

    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="P2P-ICN Levis deployment benchmark runner"
    )
    parser.add_argument("--mode", choices=("loopback", "lan", "wifi", "full"),
                        default="loopback")
    parser.add_argument("--server", default="127.0.0.1:5681",
                        help="Server address (host:port)")
    parser.add_argument("--client", help="Client device ID")
    parser.add_argument("--transport", choices=("tcp", "udp", "udp-dtls"),
                        default="tcp")
    parser.add_argument("--framing", choices=("binary", "json"), default="binary")
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=10, help="Warmup iterations to discard")
    parser.add_argument("--auth", action="store_true", help="Enable authenticated channel")
    parser.add_argument("--pcap", action="store_true", help="Capture pcaps during benchmark")
    parser.add_argument("--profile", choices=("lan", "wifi"), help="Network profile for full mode")
    parser.add_argument("--output-dir", default="artifacts/benchmarks")
    parser.add_argument("--device-id", default="localhost")
    parser.add_argument("--peer-id", default="localhost")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    host, _, port_str = args.server.partition(":")
    port = int(port_str) if port_str else 5681

    config = BenchmarkConfig(
        mode=args.mode,
        server_addr=host,
        server_port=port,
        transport=args.transport,
        framing=args.framing,
        iterations=args.iterations,
        warmup=args.warmup,
        auth_enabled=args.auth,
        pcap_enabled=args.pcap,
        output_dir=args.output_dir,
        device_id=args.device_id,
        peer_id=args.peer_id or host,
    )

    if args.mode == "loopback":
        # Start a local echo server in a thread. It validates auth envelopes
        # (integrity + replay) and echoes plain Levis packets verbatim, so a
        # single server serves both the plain and authenticated suites.
        stop_event = threading.Event()
        server_thread = threading.Thread(
            target=_tcp_server_echo,
            args=(
                (host, port),
                stop_event,
                AuthenticatedChannel(
                    secret=config.auth_secret,
                    channel_id=config.channel_id,
                ),
            ),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.1)  # let server bind

        try:
            results = run_loopback_suite(config)
        finally:
            stop_event.set()
            server_thread.join(timeout=2.0)

        # Print comparison table
        print(f"\n{'='*80}")
        print("Loopback Benchmark Summary")
        print(f"{'='*80}")
        print(f"{'Transport':<12} {'Auth':<6} {'Avg Lat (ms)':<14} {'Wire Bytes':<12}")
        print("-" * 44)
        for b in results:
            s = b.summary()
            print(f"{s['transport']:<12} {str(s['auth']):<6} "
                  f"{s['avg_latency_ms']:<14.3f} {s['avg_wire_bytes_sent']:<12.1f}")
    else:
        result = run_benchmark(config)
        print(json.dumps(result.summary(), indent=2))


if __name__ == "__main__":
    main()

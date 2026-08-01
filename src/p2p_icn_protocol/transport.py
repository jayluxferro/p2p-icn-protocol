from __future__ import annotations

import argparse
import csv
import json
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from statistics import fmean
from time import perf_counter_ns

from .protocol import (
    AuthenticatedChannel,
    Packet,
    build_ack,
    build_discovery,
    build_request,
    build_response,
    fixture_flow_id,
)


@dataclass(frozen=True, slots=True)
class BenchmarkSample:
    name: str
    description: str
    packet: Packet


def build_benchmark_samples() -> tuple[BenchmarkSample, ...]:
    request_flow_id = fixture_flow_id(41)
    response_flow_id = fixture_flow_id(42)
    bulk_response_flow_id = fixture_flow_id(44)
    ack_flow_id = fixture_flow_id(43)
    telemetry_batch = "|".join(
        f"sensor-{index:02d}=temperature:{20.0 + (index * 0.3):.1f};humidity:{45 + index}"
        for index in range(1, 17)
    )
    return (
        BenchmarkSample(
            name="discovery",
            description="Stateless discovery probe used before content requests.",
            packet=build_discovery("ndn/local/sensor"),
        ),
        BenchmarkSample(
            name="request",
            description="Interest packet with an explicit deterministic fixture flow identity.",
            packet=build_request(
                "ndn/local/sensor",
                seq=41,
                interest="telemetry/latest",
                flow_id=request_flow_id,
            ),
        ),
        BenchmarkSample(
            name="response",
            description="Compact single-reading content response bound to the request flow identity.",
            packet=build_response(
                "ndn/local/sensor",
                seq=42,
                data="temperature=25.0",
                flow_id=response_flow_id,
            ),
        ),
        BenchmarkSample(
            name="bulk_response",
            description="Larger multi-reading telemetry batch used to expose payload-size-dependent transport overhead.",
            packet=build_response(
                "ndn/local/sensor/batch",
                seq=44,
                data=telemetry_batch,
                flow_id=bulk_response_flow_id,
            ),
        ),
        BenchmarkSample(
            name="ack",
            description="Terminal acknowledgement for the active flow.",
            packet=build_ack(
                "ndn/local/sensor",
                seq=43,
                flow_id=ack_flow_id,
            ),
        ),
    )


def _messages_per_second(avg_ns: float) -> float:
    if avg_ns <= 0:
        return 0.0
    return round(1_000_000_000 / avg_ns, 2)


def _round_ns(value: float) -> float:
    return round(value, 2)


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    if percentile <= 0:
        return float(min(values))
    if percentile >= 1:
        return float(max(values))

    ordered = sorted(float(value) for value in values)
    position = (len(ordered) - 1) * percentile
    lower_index = int(position)
    upper_index = min(lower_index + 1, len(ordered) - 1)
    lower = ordered[lower_index]
    upper = ordered[upper_index]
    weight = position - lower_index
    return lower + (upper - lower) * weight


def _mode_label(mode: str) -> str:
    labels = {
        "levis": "Levis binary",
        "authenticated_levis": "Authenticated Levis",
    }
    return labels.get(mode, mode.replace("_", " ").title())


def _summary_row(summary: dict[str, object], *, mode: str) -> dict[str, object]:
    return {
        "mode": mode,
        "label": _mode_label(mode),
        **summary,
    }


def _measure_packet(
    packet: Packet, *, iterations: int
) -> dict[str, float | int | str]:
    """Benchmark Levis encode/decode codec performance."""
    start = perf_counter_ns()
    last_wire = b""
    for _ in range(iterations):
        last_wire = packet.encode_levis()
    encode_total_ns = perf_counter_ns() - start

    start = perf_counter_ns()
    for _ in range(iterations):
        Packet.decode_levis(last_wire)
    decode_total_ns = perf_counter_ns() - start

    average_encode_ns = encode_total_ns / iterations
    average_decode_ns = decode_total_ns / iterations
    average_round_trip_ns = average_encode_ns + average_decode_ns
    wire_bytes = len(last_wire)
    return {
        "transport": "levis",
        "authenticated": False,
        "wire_bytes": wire_bytes,
        "encode_total_ns": encode_total_ns,
        "decode_total_ns": decode_total_ns,
        "average_encode_ns": _round_ns(average_encode_ns),
        "average_decode_ns": _round_ns(average_decode_ns),
        "average_round_trip_ns": _round_ns(average_round_trip_ns),
        "encode_messages_per_second": _messages_per_second(average_encode_ns),
        "decode_messages_per_second": _messages_per_second(average_decode_ns),
        "round_trip_messages_per_second": _messages_per_second(average_round_trip_ns),
    }


def _measure_authenticated_packet(
    packet: Packet,
    *,
    iterations: int,
    secret: str,
    channel_id: str,
) -> dict[str, float | int | str]:
    """Benchmark authenticated envelope encode/decode."""
    encoder = AuthenticatedChannel(secret=secret, channel_id=channel_id)
    start = perf_counter_ns()
    wires = [
        encoder.encode(packet, nonce=f"levis-nonce-{index}")
        for index in range(iterations)
    ]
    encode_total_ns = perf_counter_ns() - start

    decoder = AuthenticatedChannel(secret=secret, channel_id=channel_id)
    start = perf_counter_ns()
    for wire in wires:
        decoder.decode(wire)
    decode_total_ns = perf_counter_ns() - start

    average_encode_ns = encode_total_ns / iterations
    average_decode_ns = decode_total_ns / iterations
    average_round_trip_ns = average_encode_ns + average_decode_ns
    average_wire_bytes = fmean(len(wire) for wire in wires)
    return {
        "transport": "levis",
        "authenticated": True,
        "wire_bytes": round(average_wire_bytes, 2),
        "encode_total_ns": encode_total_ns,
        "decode_total_ns": decode_total_ns,
        "average_encode_ns": _round_ns(average_encode_ns),
        "average_decode_ns": _round_ns(average_decode_ns),
        "average_round_trip_ns": _round_ns(average_round_trip_ns),
        "encode_messages_per_second": _messages_per_second(average_encode_ns),
        "decode_messages_per_second": _messages_per_second(average_decode_ns),
        "round_trip_messages_per_second": _messages_per_second(average_round_trip_ns),
    }


def _aggregate_mode(
    mode: str, rows: list[dict[str, object]]
) -> dict[str, float | int | str]:
    average_wire_bytes = fmean(float(row["wire_bytes"]) for row in rows)
    average_encode_ns = fmean(float(row["average_encode_ns"]) for row in rows)
    average_decode_ns = fmean(float(row["average_decode_ns"]) for row in rows)
    average_round_trip_ns = fmean(float(row["average_round_trip_ns"]) for row in rows)
    return {
        "mode": mode,
        "sample_count": len(rows),
        "average_wire_bytes": round(average_wire_bytes, 2),
        "corpus_wire_bytes": round(sum(float(row["wire_bytes"]) for row in rows), 2),
        "average_encode_ns": _round_ns(average_encode_ns),
        "average_decode_ns": _round_ns(average_decode_ns),
        "average_round_trip_ns": _round_ns(average_round_trip_ns),
        "encode_messages_per_second": _messages_per_second(average_encode_ns),
        "decode_messages_per_second": _messages_per_second(average_decode_ns),
        "round_trip_messages_per_second": _messages_per_second(average_round_trip_ns),
    }


def _aggregate_loopback_mode(
    mode: str, rows: list[dict[str, object]]
) -> dict[str, float | int | str]:
    average_wire_bytes = fmean(float(row["wire_bytes"]) for row in rows)
    average_round_trip_ns = fmean(float(row["average_round_trip_ns"]) for row in rows)
    p50_round_trip_ns = fmean(float(row["p50_round_trip_ns"]) for row in rows)
    p95_round_trip_ns = fmean(float(row["p95_round_trip_ns"]) for row in rows)
    throughput_bytes_per_second = fmean(
        float(row["throughput_bytes_per_second"]) for row in rows
    )
    return {
        "mode": mode,
        "sample_count": len(rows),
        "average_wire_bytes": round(average_wire_bytes, 2),
        "average_round_trip_ns": _round_ns(average_round_trip_ns),
        "p50_round_trip_ns": _round_ns(p50_round_trip_ns),
        "p95_round_trip_ns": _round_ns(p95_round_trip_ns),
        "round_trip_messages_per_second": _messages_per_second(average_round_trip_ns),
        "throughput_bytes_per_second": round(throughput_bytes_per_second, 2),
    }


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("socket closed during loopback benchmark")
        chunks.extend(chunk)
    return bytes(chunks)


def _loopback_server(listener: socket.socket, stop_event: threading.Event) -> None:
    listener.settimeout(0.1)
    while not stop_event.is_set():
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            if stop_event.is_set():
                return
            raise
        with conn:
            while True:
                try:
                    header = _recv_exact(conn, 4)
                    size = int.from_bytes(header, "big")
                    payload = _recv_exact(conn, size)
                    conn.sendall(header + payload)
                except (ConnectionError, OSError):
                    break


def _measure_loopback_packet(
    packet: Packet,
    *,
    iterations: int,
    authenticated: bool,
    secret: str,
    channel_id: str,
    address: tuple[str, int],
) -> dict[str, float | int | str]:
    if authenticated:
        encoder = AuthenticatedChannel(secret=secret, channel_id=channel_id)
        decoder = AuthenticatedChannel(secret=secret, channel_id=channel_id)
        wires = [
            encoder.encode(
                packet, nonce=f"loopback-levis-{index}"
            )
            for index in range(iterations)
        ]
    else:
        wire = packet.encode_levis()
        wires = [wire for _ in range(iterations)]
        decoder = None

    total_wire_bytes = 0
    round_trip_samples_ns: list[float] = []
    with socket.create_connection(address, timeout=5.0) as conn:
        conn.settimeout(5.0)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for wire in wires:
            frame = len(wire).to_bytes(4, "big") + wire
            iteration_start = perf_counter_ns()
            conn.sendall(frame)
            echoed_size = int.from_bytes(_recv_exact(conn, 4), "big")
            echoed_wire = _recv_exact(conn, echoed_size)
            total_wire_bytes += echoed_size
            if decoder is None:
                Packet.decode_levis(echoed_wire)
            else:
                decoder.decode(echoed_wire)
            round_trip_samples_ns.append(float(perf_counter_ns() - iteration_start))

    total_ns = sum(round_trip_samples_ns)
    average_round_trip_ns = total_ns / iterations
    total_payload_bytes = total_wire_bytes * 2
    throughput_bytes_per_second = (
        0.0 if total_ns <= 0 else (total_payload_bytes * 1_000_000_000) / total_ns
    )
    average_wire_bytes = fmean(len(wire) for wire in wires)
    return {
        "transport": "levis",
        "authenticated": authenticated,
        "wire_bytes": round(average_wire_bytes, 2),
        "average_round_trip_ns": _round_ns(average_round_trip_ns),
        "min_round_trip_ns": _round_ns(min(round_trip_samples_ns)),
        "p50_round_trip_ns": _round_ns(_percentile(round_trip_samples_ns, 0.5)),
        "p95_round_trip_ns": _round_ns(_percentile(round_trip_samples_ns, 0.95)),
        "max_round_trip_ns": _round_ns(max(round_trip_samples_ns)),
        "round_trip_messages_per_second": _messages_per_second(average_round_trip_ns),
        "throughput_bytes_per_second": round(throughput_bytes_per_second, 2),
    }


def _run_live_loopback_benchmark(
    *,
    iterations: int,
    secret: str,
    channel_id: str,
) -> dict[str, object]:
    listener = socket.create_server(("127.0.0.1", 0), backlog=4)
    stop_event = threading.Event()
    server_thread = threading.Thread(
        target=_loopback_server,
        args=(listener, stop_event),
        name="p2p-icn-loopback-server",
        daemon=True,
    )
    server_thread.start()
    address = ("127.0.0.1", listener.getsockname()[1])
    try:
        rows: list[dict[str, object]] = []
        for sample in build_benchmark_samples():
            # Plain Levis
            rows.append(
                {
                    "sample": sample.name,
                    "description": sample.description,
                    **_measure_loopback_packet(
                        sample.packet,
                        iterations=iterations,
                        authenticated=False,
                        secret=secret,
                        channel_id=channel_id,
                        address=address,
                    ),
                }
            )
            # Authenticated Levis
            rows.append(
                {
                    "sample": sample.name,
                    "description": sample.description,
                    **_measure_loopback_packet(
                        sample.packet,
                        iterations=iterations,
                        authenticated=True,
                        secret=secret,
                        channel_id=channel_id,
                        address=address,
                    ),
                }
            )

        mode_rows = {
            "levis": [
                row
                for row in rows
                if row["transport"] == "levis" and row["authenticated"] is False
            ],
            "authenticated_levis": [
                row
                for row in rows
                if row["transport"] == "levis" and row["authenticated"] is True
            ],
        }
        summary = {
            mode: _aggregate_loopback_mode(mode, typed_rows)
            for mode, typed_rows in mode_rows.items()
        }
        return {
            "transport": "localhost_tcp_echo",
            "iterations": iterations,
            "notes": {
                "scope": "Localhost TCP echo benchmark that measures real socket round-trip transport for pre-encoded Levis packet wires on 127.0.0.1.",
                "security_boundary": "These loopback measurements include local kernel/socket overhead and packet validation on receive, but they are still single-host results rather than LAN/Wi-Fi deployment claims.",
            },
            "results": rows,
            "summary": summary,
            "comparisons": _summary_comparisons(summary),
        }
    finally:
        stop_event.set()
        listener.close()
        server_thread.join(timeout=1.0)


def _summary_comparisons(
    summary: dict[str, dict[str, float | int | str]],
) -> dict[str, dict[str, float]]:
    levis_summary = summary["levis"]
    auth_levis_summary = summary["authenticated_levis"]

    def _ratio(delta: float, baseline: float) -> float:
        if baseline == 0:
            return 0.0
        return round(delta / baseline, 4)

    auth_overhead = float(auth_levis_summary["average_wire_bytes"]) - float(
        levis_summary["average_wire_bytes"]
    )

    return {
        "authenticated_over_plain": {
            "wire_bytes_overhead": round(auth_overhead, 2),
            "wire_overhead_ratio": _ratio(
                auth_overhead, float(levis_summary["average_wire_bytes"])
            ),
            "round_trip_overhead_ratio": _ratio(
                float(auth_levis_summary["average_round_trip_ns"])
                - float(levis_summary["average_round_trip_ns"]),
                float(levis_summary["average_round_trip_ns"]),
            ),
        },
    }


def run_transport_benchmark(
    *,
    iterations: int = 2_000,
    loopback_iterations: int = 0,
    secret: str = "shared-secret",
    channel_id: str = "lan-a",
) -> dict[str, object]:
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if loopback_iterations < 0:
        raise ValueError("loopback_iterations must be at least 0")

    rows: list[dict[str, object]] = []
    for sample in build_benchmark_samples():
        rows.append(
            {
                "sample": sample.name,
                "description": sample.description,
                **_measure_packet(sample.packet, iterations=iterations),
            }
        )
        rows.append(
            {
                "sample": sample.name,
                "description": sample.description,
                **_measure_authenticated_packet(
                    sample.packet,
                    iterations=iterations,
                    secret=secret,
                    channel_id=channel_id,
                ),
            }
        )

    mode_rows = {
        "levis": [
            row
            for row in rows
            if row["transport"] == "levis" and row["authenticated"] is False
        ],
        "authenticated_levis": [
            row
            for row in rows
            if row["transport"] == "levis" and row["authenticated"] is True
        ],
    }
    summary = {
        mode: _aggregate_mode(mode, typed_rows)
        for mode, typed_rows in mode_rows.items()
    }
    payload = {
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "iterations": iterations,
        "channel_id": channel_id,
        "notes": {
            "scope": "Microbenchmark of local Levis packet serialization and authenticated-envelope overhead; not a live LAN/Wi-Fi transport run.",
            "security_boundary": "Authenticated modes measure HMAC envelope overhead with bounded nonce replay tracking, but do not replace full key exchange or session security.",
        },
        "results": rows,
        "summary": summary,
        "comparisons": _summary_comparisons(summary),
    }
    if loopback_iterations:
        payload["live_loopback"] = _run_live_loopback_benchmark(
            iterations=loopback_iterations,
            secret=secret,
            channel_id=channel_id,
        )
    return payload


def build_transport_benchmark_bundle(payload: dict[str, object]) -> dict[str, str]:
    summary = payload["summary"]
    comparisons = payload["comparisons"]
    results = payload["results"]
    assert isinstance(summary, dict)
    assert isinstance(comparisons, dict)
    assert isinstance(results, list)

    ordered_modes = ["levis", "authenticated_levis"]
    summary_rows = [
        _summary_row(summary[mode], mode=mode)
        for mode in ordered_modes
        if mode in summary
    ]

    markdown_lines = [
        "# Transport benchmark summary",
        "",
        f"- Generated at: {payload['generated_at']}",
        f"- Iterations per sample/mode: {payload['iterations']}",
        f"- Channel identifier: {payload['channel_id']}",
        f"- Scope: {payload['notes']['scope']}",
        f"- Security boundary: {payload['notes']['security_boundary']}",
        "",
        "## Headline comparisons",
        "",
        (
            "- Adding the authenticated envelope to Levis binary increases average wire size by "
            f"{comparisons['authenticated_over_plain']['wire_bytes_overhead']} bytes and average round-trip codec cost by "
            f"{comparisons['authenticated_over_plain']['round_trip_overhead_ratio'] * 100:.2f}%."
        ),
        "",
        "## Mode summary",
        "",
        "| Mode | Avg wire bytes | Avg round-trip ns | Round-trip msg/s |",
        "| --- | ---: | ---: | ---: |",
    ]
    markdown_lines.extend(
        f"| {row['label']} | {row['average_wire_bytes']} | {row['average_round_trip_ns']} | {row['round_trip_messages_per_second']} |"
        for row in summary_rows
    )
    markdown_lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "- These numbers are host-local codec measurements that quantify Levis serialization and authenticated-envelope overhead; they are not end-to-end network throughput or latency claims.",
            "- The authenticated channel introduces a reproducible integrity/anti-replay overhead that should be budgeted explicitly when the protocol is lifted into a real transport stack.",
        ]
    )

    live_loopback = payload.get("live_loopback")
    if isinstance(live_loopback, dict):
        loopback_summary = live_loopback.get("summary")
        loopback_comparisons = live_loopback.get("comparisons")
        loopback_notes = live_loopback.get("notes")
        if (
            isinstance(loopback_summary, dict)
            and isinstance(loopback_comparisons, dict)
            and isinstance(loopback_notes, dict)
        ):
            markdown_lines.extend(
                [
                    "",
                    "## Localhost TCP loopback",
                    "",
                    f"- Iterations per sample/mode: {live_loopback['iterations']}",
                    f"- Scope: {loopback_notes['scope']}",
                    f"- Security boundary: {loopback_notes['security_boundary']}",
                    (
                        "- Authenticated Levis reaches "
                        f"{loopback_summary['authenticated_levis']['throughput_bytes_per_second']} B/s on average across the bounded localhost round-trip runs."
                    ),
                    "",
                    "| Mode | Avg round-trip ns | p50 ns | p95 ns | Throughput B/s |",
                    "| --- | ---: | ---: | ---: | ---: |",
                ]
            )
            markdown_lines.extend(
                f"| {_mode_label(mode)} | {loopback_summary[mode]['average_round_trip_ns']} | {loopback_summary[mode]['p50_round_trip_ns']} | {loopback_summary[mode]['p95_round_trip_ns']} | {loopback_summary[mode]['throughput_bytes_per_second']} |"
                for mode in ordered_modes
                if mode in loopback_summary
            )

    csv_buffer = StringIO()
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=[
            "mode",
            "label",
            "sample_count",
            "average_wire_bytes",
            "corpus_wire_bytes",
            "average_encode_ns",
            "average_decode_ns",
            "average_round_trip_ns",
            "encode_messages_per_second",
            "decode_messages_per_second",
            "round_trip_messages_per_second",
        ],
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(summary_rows)

    samples = sorted({str(row["sample"]) for row in results})
    per_sample_wire_bytes: list[dict[str, object]] = []
    per_sample_round_trip_ns: list[dict[str, object]] = []
    for sample in samples:
        matching = [row for row in results if row["sample"] == sample]
        wire_row: dict[str, object] = {"sample": sample}
        round_trip_row: dict[str, object] = {"sample": sample}
        for row in matching:
            mode = (
                f"{'authenticated_' if row['authenticated'] else ''}{row['transport']}"
            )
            wire_row[mode] = row["wire_bytes"]
            round_trip_row[mode] = row["average_round_trip_ns"]
        per_sample_wire_bytes.append(wire_row)
        per_sample_round_trip_ns.append(round_trip_row)

    figure_payload = {
        "generated_at": payload["generated_at"],
        "iterations": payload["iterations"],
        "channel_id": payload["channel_id"],
        "notes": payload["notes"],
        "mode_summary": summary_rows,
        "per_sample_wire_bytes": per_sample_wire_bytes,
        "per_sample_round_trip_ns": per_sample_round_trip_ns,
        "headline_comparisons": comparisons,
    }
    loopback_latency_csv = ""
    loopback_throughput_csv = ""
    if isinstance(live_loopback, dict):
        loopback_summary = live_loopback.get("summary")
        loopback_comparisons = live_loopback.get("comparisons")
        loopback_results = live_loopback.get("results")
        if isinstance(loopback_summary, dict) and isinstance(
            loopback_comparisons, dict
        ):
            figure_payload["loopback_summary"] = [
                _summary_row(loopback_summary[mode], mode=mode)
                for mode in ordered_modes
                if mode in loopback_summary
            ]
            figure_payload["loopback_headline_comparisons"] = loopback_comparisons
        if isinstance(loopback_results, list):
            loopback_samples = sorted({str(row["sample"]) for row in loopback_results})
            loopback_percentiles: list[dict[str, object]] = []
            loopback_throughput_rows: list[dict[str, object]] = []
            for sample in loopback_samples:
                matching = [row for row in loopback_results if row["sample"] == sample]
                percentile_row: dict[str, object] = {"sample": sample}
                throughput_row: dict[str, object] = {"sample": sample}
                for row in matching:
                    mode = f"{'authenticated_' if row['authenticated'] else ''}{row['transport']}"
                    percentile_row[f"{mode}_p50_ns"] = row["p50_round_trip_ns"]
                    percentile_row[f"{mode}_p95_ns"] = row["p95_round_trip_ns"]
                    throughput_row[mode] = row["throughput_bytes_per_second"]
                loopback_percentiles.append(percentile_row)
                loopback_throughput_rows.append(throughput_row)
            figure_payload["loopback_per_sample_round_trip_percentiles"] = (
                loopback_percentiles
            )
            figure_payload["loopback_per_sample_throughput_bytes_per_second"] = (
                loopback_throughput_rows
            )

            loopback_latency_buffer = StringIO()
            loopback_latency_writer = csv.DictWriter(
                loopback_latency_buffer,
                fieldnames=[
                    "sample",
                    "levis_p50_ns",
                    "levis_p95_ns",
                    "authenticated_levis_p50_ns",
                    "authenticated_levis_p95_ns",
                ],
                lineterminator="\n",
            )
            loopback_latency_writer.writeheader()
            loopback_latency_writer.writerows(
                {
                    "sample": row["sample"],
                    "levis_p50_ns": row.get("levis_p50_ns", 0.0),
                    "levis_p95_ns": row.get("levis_p95_ns", 0.0),
                    "authenticated_levis_p50_ns": row.get(
                        "authenticated_levis_p50_ns", 0.0
                    ),
                    "authenticated_levis_p95_ns": row.get(
                        "authenticated_levis_p95_ns", 0.0
                    ),
                }
                for row in loopback_percentiles
            )
            loopback_latency_csv = loopback_latency_buffer.getvalue()

            loopback_csv_buffer = StringIO()
            loopback_writer = csv.DictWriter(
                loopback_csv_buffer,
                fieldnames=[
                    "sample",
                    "levis_throughput_bytes_per_second",
                    "authenticated_levis_throughput_bytes_per_second",
                ],
                lineterminator="\n",
            )
            loopback_writer.writeheader()
            loopback_writer.writerows(
                {
                    "sample": row["sample"],
                    "levis_throughput_bytes_per_second": row.get("levis", 0.0),
                    "authenticated_levis_throughput_bytes_per_second": row.get(
                        "authenticated_levis", 0.0
                    ),
                }
                for row in loopback_throughput_rows
            )
            loopback_throughput_csv = loopback_csv_buffer.getvalue()

    bundle = {
        "transport-summary.md": "\n".join(markdown_lines) + "\n",
        "transport-summary.csv": csv_buffer.getvalue(),
        "figure-series.json": json.dumps(figure_payload, indent=2) + "\n",
        "transport-benchmark.json": json.dumps(payload, indent=2) + "\n",
    }
    if loopback_latency_csv:
        bundle["loopback-latency-percentiles.csv"] = loopback_latency_csv
    if loopback_throughput_csv:
        bundle["loopback-throughput.csv"] = loopback_throughput_csv
    return bundle


def save_transport_benchmark_bundle(
    payload: dict[str, object], bundle_dir: Path
) -> list[Path]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    written_paths: list[Path] = []
    for name, content in build_transport_benchmark_bundle(payload).items():
        destination = bundle_dir / name
        destination.write_text(content, encoding="utf-8")
        written_paths.append(destination)
    return written_paths


def save_transport_benchmark(
    payload: dict[str, object], output: Path | None = None
) -> Path:
    root = Path(__file__).resolve().parents[2]
    out_dir = root / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    if output is None:
        stamp = datetime.now(UTC).date().isoformat()
        output = out_dir / f"{stamp}-transport-benchmark.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return output


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark Levis packet serialization and authenticated-envelope overhead."
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=2_000,
        help="Number of encode/decode iterations per sample and transport mode.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional explicit JSON output path for the benchmark artifact.",
    )
    parser.add_argument(
        "--channel-id",
        default="lan-a",
        help="Channel identifier to bind authenticated-envelope measurements to.",
    )
    parser.add_argument(
        "--loopback-iterations",
        type=int,
        default=0,
        help="Optional bounded localhost TCP echo iterations per sample/mode for a live loopback transport artifact.",
    )
    parser.add_argument(
        "--bundle-dir",
        type=Path,
        help="Optional directory for a manuscript-facing bundle (markdown, CSV, figure JSON, and a copied benchmark artifact).",
    )
    parser.add_argument(
        "--secret",
        default="shared-secret",
        help="Shared secret used for authenticated-envelope measurements.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    payload = run_transport_benchmark(
        iterations=args.iterations,
        loopback_iterations=args.loopback_iterations,
        secret=args.secret,
        channel_id=args.channel_id,
    )
    out_path = save_transport_benchmark(payload, args.output)
    bundle_paths = []
    if args.bundle_dir is not None:
        bundle_paths = save_transport_benchmark_bundle(payload, args.bundle_dir)
    print(json.dumps(payload, indent=2))
    print(f"\nSaved results to: {out_path}")
    if bundle_paths:
        print(f"Saved bundle files to: {args.bundle_dir}")


if __name__ == "__main__":
    main()

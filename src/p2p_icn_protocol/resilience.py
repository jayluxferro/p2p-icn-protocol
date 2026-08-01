from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .protocol import (
    FlowState,
    Packet,
    build_ack,
    build_discovery,
    build_request,
    build_response,
    fixture_flow_id,
)


@dataclass(frozen=True, slots=True)
class TimedPacket:
    packet: Packet
    tick: int


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    description: str
    packets: tuple[TimedPacket, ...]
    timeout_steps: int = 3
    max_retries: int = 2


def _packet_wire_metrics(packet: Packet) -> dict[str, int | float | str]:
    """Measure Levis binary wire size, with a JSON reference for comparison."""
    levis_bytes = len(packet.encode_levis())
    # Reference JSON size (canonical JSON of core fields, same as old debug format).
    import json as _json

    json_ref = _json.dumps(
        {
            "kind": packet.kind,
            "name": packet.name.hex(),
            "seq": packet.seq,
            "payload": packet.payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    json_bytes = len(json_ref)
    bytes_saved = json_bytes - levis_bytes
    reduction_ratio = round(bytes_saved / json_bytes, 4) if json_bytes else 0.0
    return {
        "kind": packet.kind,
        "json_bytes": json_bytes,
        "binary_bytes": levis_bytes,
        "bytes_saved": bytes_saved,
        "reduction_ratio": reduction_ratio,
    }


def _scenario_wire_metrics(scenario: Scenario) -> dict[str, int | float | str]:
    json_total = 0
    levis_total = 0
    for item in scenario.packets:
        metrics = _packet_wire_metrics(item.packet)
        json_total += int(metrics["json_bytes"])
        levis_total += int(metrics["binary_bytes"])
    bytes_saved = json_total - levis_total
    reduction_ratio = round(bytes_saved / json_total, 4) if json_total else 0.0
    return {
        "scenario": scenario.name,
        "json_wire_bytes": json_total,
        "binary_wire_bytes": levis_total,
        "bytes_saved": bytes_saved,
        "reduction_ratio": reduction_ratio,
    }


def _scenario_metrics(scenario: Scenario, outcome: str, status: str) -> dict:
    ticks = [item.tick for item in scenario.packets]
    request_ticks = [
        item.tick for item in scenario.packets if item.packet.kind == "request"
    ]
    response_ticks = [
        item.tick for item in scenario.packets if item.packet.kind == "response"
    ]
    ack_ticks = [item.tick for item in scenario.packets if item.packet.kind == "ack"]
    first_tick = min(ticks) if ticks else None
    last_tick = max(ticks) if ticks else None
    first_request_tick = request_ticks[0] if request_ticks else None
    first_response_tick = response_ticks[0] if response_ticks else None
    ack_tick = ack_ticks[0] if ack_ticks else None
    if first_request_tick is not None and last_tick is not None:
        elapsed_ticks = last_tick - first_request_tick
    elif first_tick is not None and last_tick is not None:
        elapsed_ticks = last_tick - first_tick
    else:
        elapsed_ticks = None
    completion_latency_ticks = None
    if (
        outcome == "completed"
        and first_request_tick is not None
        and ack_tick is not None
    ):
        completion_latency_ticks = ack_tick - first_request_tick
    response_latency_ticks = None
    if first_request_tick is not None and first_response_tick is not None:
        response_latency_ticks = first_response_tick - first_request_tick

    return {
        "packet_count": len(scenario.packets),
        "first_tick": first_tick,
        "last_tick": last_tick,
        "elapsed_ticks": elapsed_ticks,
        "first_request_tick": first_request_tick,
        "first_response_tick": first_response_tick,
        "ack_tick": ack_tick,
        "response_latency_ticks": response_latency_ticks,
        "completion_latency_ticks": completion_latency_ticks,
        "terminal_status": status,
    }


def _scenario_retry_count(scenario: Scenario) -> int:
    seen_flow_ids: set[str] = set()
    retry_count = 0
    for timed_packet in scenario.packets:
        if timed_packet.packet.kind != "request":
            continue
        flow_id = timed_packet.packet.payload.get("flow_id")
        if isinstance(flow_id, str) and flow_id in seen_flow_ids:
            retry_count += 1
        elif isinstance(flow_id, str):
            seen_flow_ids.add(flow_id)
    return retry_count


def _run_scenario(scenario: Scenario) -> dict:
    flow = FlowState(
        timeout_steps=scenario.timeout_steps, max_retries=scenario.max_retries
    )
    error = None
    for timed_packet in scenario.packets:
        try:
            flow.observe(timed_packet.packet, tick=timed_packet.tick)
        except (
            Exception
        ) as exc:  # bounded local scaffold; capture failure reason for reporting
            error = str(exc)
            break

    if error:
        outcome = "rejected"
    elif flow.completed:
        outcome = "completed"
    else:
        outcome = "incomplete"

    result = {
        "scenario": scenario.name,
        "description": scenario.description,
        "outcome": outcome,
        "status": flow.status(),
        "error": error,
    }
    result["metrics"] = _scenario_metrics(
        scenario, outcome=outcome, status=result["status"]
    )
    return result


def default_scenarios() -> tuple[Scenario, ...]:
    name = "ndn/local/sensor"
    return (
        Scenario(
            name="in_order",
            description="Nominal request-response-ack exchange completes.",
            packets=(
                TimedPacket(build_discovery(name), tick=0),
                TimedPacket(
                    build_request(
                        name,
                        seq=3,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(3),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        name, seq=3, data="temperature=25.0", flow_id=fixture_flow_id(3)
                    ),
                    tick=2,
                ),
                TimedPacket(build_ack(name, seq=3, flow_id=fixture_flow_id(3)), tick=3),
            ),
        ),
        Scenario(
            name="timeout_retry_then_success",
            description="A timed retransmission inside the retry budget recovers the flow.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=4,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(4),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_request(
                        name,
                        seq=4,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(4),
                    ),
                    tick=5,
                ),
                TimedPacket(
                    build_response(
                        name, seq=4, data="temperature=25.0", flow_id=fixture_flow_id(4)
                    ),
                    tick=6,
                ),
                TimedPacket(build_ack(name, seq=4, flow_id=fixture_flow_id(4)), tick=7),
            ),
        ),
        Scenario(
            name="ack_before_response",
            description="Out-of-order ACK is rejected before completion.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=5,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(5),
                    ),
                    tick=1,
                ),
                TimedPacket(build_ack(name, seq=5, flow_id=fixture_flow_id(5)), tick=2),
                TimedPacket(
                    build_response(
                        name, seq=5, data="temperature=25.0", flow_id=fixture_flow_id(5)
                    ),
                    tick=3,
                ),
            ),
        ),
        Scenario(
            name="wrong_sequence_response",
            description="Injected response on the wrong sequence is rejected.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=6,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(6),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        name,
                        seq=99,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(6),
                    ),
                    tick=2,
                ),
                TimedPacket(build_ack(name, seq=6, flow_id=fixture_flow_id(6)), tick=3),
            ),
        ),
        Scenario(
            name="missing_ack_timeout",
            description="Loss of the terminal ACK eventually times out the flow instead of falsely completing it.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=7,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(7),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        name, seq=7, data="temperature=25.0", flow_id=fixture_flow_id(7)
                    ),
                    tick=2,
                ),
                TimedPacket(build_ack(name, seq=7, flow_id=fixture_flow_id(7)), tick=6),
            ),
        ),
        Scenario(
            name="duplicate_response_same_payload",
            description="A duplicate response with the same payload is tolerated until the terminal ACK arrives.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=8,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(8),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        name, seq=8, data="temperature=25.0", flow_id=fixture_flow_id(8)
                    ),
                    tick=2,
                ),
                TimedPacket(
                    build_response(
                        name, seq=8, data="temperature=25.0", flow_id=fixture_flow_id(8)
                    ),
                    tick=3,
                ),
                TimedPacket(build_ack(name, seq=8, flow_id=fixture_flow_id(8)), tick=4),
            ),
        ),
        Scenario(
            name="duplicate_response_conflict",
            description="A conflicting duplicate response is rejected as a possible poisoning attempt.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=9,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(9),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        name, seq=9, data="temperature=25.0", flow_id=fixture_flow_id(9)
                    ),
                    tick=2,
                ),
                TimedPacket(
                    build_response(
                        name, seq=9, data="temperature=99.0", flow_id=fixture_flow_id(9)
                    ),
                    tick=3,
                ),
                TimedPacket(build_ack(name, seq=9, flow_id=fixture_flow_id(9)), tick=4),
            ),
        ),
        Scenario(
            name="retry_budget_exhausted",
            description="Repeated retransmissions beyond the retry budget are rejected.",
            packets=(
                TimedPacket(
                    build_request(
                        name,
                        seq=10,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(10),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_request(
                        name,
                        seq=10,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(10),
                    ),
                    tick=5,
                ),
                TimedPacket(
                    build_request(
                        name,
                        seq=10,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(10),
                    ),
                    tick=9,
                ),
                TimedPacket(
                    build_request(
                        name,
                        seq=10,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(10),
                    ),
                    tick=13,
                ),
            ),
        ),
    )


def run_matrix() -> dict:
    scenarios = [_run_scenario(s) for s in default_scenarios()]
    summary = {"completed": 0, "rejected": 0, "incomplete": 0}
    for item in scenarios:
        summary[item["outcome"]] += 1
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "summary": summary,
    }


def _build_loss_budget_scenario(loss_budget: int) -> Scenario:
    name = "ndn/local/sensor"
    flow_id = fixture_flow_id(20 + loss_budget)
    packets: list[TimedPacket] = [
        TimedPacket(
            build_request(
                name, seq=20 + loss_budget, interest="telemetry/latest", flow_id=flow_id
            ),
            tick=1,
        )
    ]
    retry_interval = 4
    current_tick = 1
    for _ in range(loss_budget):
        current_tick += retry_interval
        packets.append(
            TimedPacket(
                build_request(
                    name,
                    seq=20 + loss_budget,
                    interest="telemetry/latest",
                    flow_id=flow_id,
                ),
                tick=current_tick,
            )
        )
    if loss_budget <= 2:
        packets.append(
            TimedPacket(
                build_response(
                    name, seq=20 + loss_budget, data="temperature=25.0", flow_id=flow_id
                ),
                tick=current_tick + 1,
            )
        )
        packets.append(
            TimedPacket(
                build_ack(name, seq=20 + loss_budget, flow_id=flow_id),
                tick=current_tick + 2,
            )
        )
    return Scenario(
        name=f"loss_budget_{loss_budget}",
        description=f"Deterministic stress case with {loss_budget} consecutive response losses before recovery or timeout.",
        packets=tuple(packets),
    )


def run_stress_matrix() -> dict:
    scenarios = [
        _build_loss_budget_scenario(loss_budget) for loss_budget in range(4)
    ] + [
        Scenario(
            name="reordered_ack_after_retry",
            description="After one retry, an ACK arriving before the response is rejected.",
            packets=(
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=30,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(30),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=30,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(30),
                    ),
                    tick=5,
                ),
                TimedPacket(
                    build_ack("ndn/local/sensor", seq=30, flow_id=fixture_flow_id(30)),
                    tick=6,
                ),
            ),
        ),
        Scenario(
            name="conflicting_duplicate_after_retry",
            description="After a retry succeeds, a conflicting duplicate response is rejected as poisoning.",
            packets=(
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=31,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(31),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=31,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(31),
                    ),
                    tick=5,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=31,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(31),
                    ),
                    tick=6,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=31,
                        data="temperature=99.0",
                        flow_id=fixture_flow_id(31),
                    ),
                    tick=7,
                ),
            ),
        ),
        Scenario(
            name="stale_replayed_response_after_completion",
            description="A response replayed after the flow completed is rejected from the bounded completed-flow cache.",
            packets=(
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=32,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(32, "a"),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=32,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(32, "a"),
                    ),
                    tick=2,
                ),
                TimedPacket(
                    build_ack(
                        "ndn/local/sensor", seq=32, flow_id=fixture_flow_id(32, "a")
                    ),
                    tick=3,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=32,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(32, "a"),
                    ),
                    tick=4,
                ),
            ),
        ),
        Scenario(
            name="stale_response_old_flow_against_seq_reuse",
            description="A stale response from an older completed flow is rejected even when a new flow reuses the same sequence with a distinct identity.",
            packets=(
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=33,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(33, "a"),
                    ),
                    tick=1,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=33,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(33, "a"),
                    ),
                    tick=2,
                ),
                TimedPacket(
                    build_ack(
                        "ndn/local/sensor", seq=33, flow_id=fixture_flow_id(33, "a")
                    ),
                    tick=3,
                ),
                TimedPacket(
                    build_request(
                        "ndn/local/sensor",
                        seq=33,
                        interest="telemetry/latest",
                        flow_id=fixture_flow_id(33, "b"),
                    ),
                    tick=4,
                ),
                TimedPacket(
                    build_response(
                        "ndn/local/sensor",
                        seq=33,
                        data="temperature=25.0",
                        flow_id=fixture_flow_id(33, "a"),
                    ),
                    tick=5,
                ),
            ),
        ),
    ]

    results: list[dict] = []
    summary = {"completed": 0, "rejected": 0, "timed_out": 0}
    max_consecutive_losses_tolerated = 0
    latency_trace: list[dict] = []
    for scenario in scenarios:
        result = _run_scenario(scenario)
        retry_count = _scenario_retry_count(scenario)
        result["retry_count"] = retry_count
        if result["status"] == "timed_out":
            result["outcome"] = "timed_out"
        summary[result["outcome"]] += 1
        if (
            scenario.name.startswith("loss_budget_")
            and result["outcome"] == "completed"
        ):
            max_consecutive_losses_tolerated = max(
                max_consecutive_losses_tolerated, retry_count
            )
        if scenario.name.startswith("loss_budget_"):
            latency_trace.append(
                {
                    "scenario": scenario.name,
                    "loss_budget": retry_count,
                    "retry_count": retry_count,
                    "outcome": result["outcome"],
                    "completion_latency_ticks": result["metrics"][
                        "completion_latency_ticks"
                    ],
                    "response_latency_ticks": result["metrics"][
                        "response_latency_ticks"
                    ],
                    "packet_count": result["metrics"]["packet_count"],
                }
            )
        results.append(result)

    completed_latencies = [
        item["metrics"]["completion_latency_ticks"]
        for item in results
        if item["outcome"] == "completed"
        and item["metrics"]["completion_latency_ticks"] is not None
    ]
    completed_packet_counts = [
        item["metrics"]["packet_count"]
        for item in results
        if item["outcome"] == "completed"
    ]
    representative_packets = [
        build_discovery("ndn/local/sensor"),
        build_request(
            "ndn/local/sensor",
            seq=41,
            interest="telemetry/latest",
            flow_id=fixture_flow_id(41),
        ),
        build_response(
            "ndn/local/sensor",
            seq=41,
            data="temperature=25.0",
            flow_id=fixture_flow_id(41),
        ),
        build_ack("ndn/local/sensor", seq=41, flow_id=fixture_flow_id(41)),
    ]
    packet_wire_profile = [
        _packet_wire_metrics(packet) for packet in representative_packets
    ]
    wire_trace = []
    for scenario in scenarios:
        if scenario.name.startswith("loss_budget_"):
            wire_metrics = _scenario_wire_metrics(scenario)
            matching_trace = next(
                item for item in latency_trace if item["scenario"] == scenario.name
            )
            wire_trace.append(
                {
                    "scenario": scenario.name,
                    "loss_budget": matching_trace["loss_budget"],
                    "outcome": matching_trace["outcome"],
                    **wire_metrics,
                }
            )

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "scenario_count": len(results),
        "scenarios": results,
        "summary": summary,
        "loss_sweep": {
            "max_consecutive_losses_tolerated": max_consecutive_losses_tolerated,
            "timeout_steps": 3,
            "max_retries": 2,
            "latency_trace": latency_trace,
            "manuscript_table": [
                {
                    "loss_budget": item["loss_budget"],
                    "outcome": item["outcome"],
                    "completion_latency_ticks": item["completion_latency_ticks"],
                    "response_latency_ticks": item["response_latency_ticks"],
                    "packet_count": item["packet_count"],
                }
                for item in latency_trace
            ],
        },
        "transport_profile": {
            "packet_encodings": packet_wire_profile,
            "loss_budget_wire_trace": wire_trace,
            "average_json_packet_bytes": round(
                sum(item["json_bytes"] for item in packet_wire_profile)
                / len(packet_wire_profile),
                3,
            ),
            "average_binary_packet_bytes": round(
                sum(item["binary_bytes"] for item in packet_wire_profile)
                / len(packet_wire_profile),
                3,
            ),
            "average_binary_reduction_ratio": round(
                sum(item["reduction_ratio"] for item in packet_wire_profile)
                / len(packet_wire_profile),
                4,
            ),
        },
        "manuscript_summary": {
            "completed_scenarios": summary["completed"],
            "timed_out_scenarios": summary["timed_out"],
            "rejected_scenarios": summary["rejected"],
            "average_completed_latency_ticks": (
                round(sum(completed_latencies) / len(completed_latencies), 3)
                if completed_latencies
                else None
            ),
            "max_completed_latency_ticks": max(completed_latencies)
            if completed_latencies
            else None,
            "average_completed_packet_count": (
                round(sum(completed_packet_counts) / len(completed_packet_counts), 3)
                if completed_packet_counts
                else None
            ),
        },
    }


def _artifact_mode(payload: dict, mode: str | None = None) -> str:
    inferred_mode = mode or ("stress" if "loss_sweep" in payload else "baseline")
    if inferred_mode not in {"baseline", "stress"}:
        raise ValueError(f"Unsupported artifact mode: {inferred_mode}")
    return inferred_mode


def _matrix_json(payload: dict) -> str:
    return json.dumps(payload, indent=2) + "\n"


def save_matrix(
    payload: dict, output_path: Path | None = None, mode: str | None = None
) -> Path:
    root = Path(__file__).resolve().parents[2]
    out_dir = root / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_mode = _artifact_mode(payload, mode)
    today = datetime.now(UTC).date().isoformat()
    default_name = (
        f"{today}-resilience-matrix.json"
        if artifact_mode == "baseline"
        else f"{today}-stress-matrix.json"
    )
    out_path = output_path or (out_dir / default_name)
    out_path.write_text(_matrix_json(payload), encoding="utf-8")
    return out_path


def _format_tick(value: int | None) -> str:
    return "—" if value is None else str(value)


def build_stress_bundle(payload: dict) -> dict[str, str]:
    from io import StringIO

    loss_sweep = payload.get("loss_sweep", {})
    latency_trace = loss_sweep.get("latency_trace", [])
    manuscript_summary = payload.get("manuscript_summary", {})
    transport_profile = payload.get("transport_profile", {})
    packet_encodings = transport_profile.get("packet_encodings", [])
    wire_trace = transport_profile.get("loss_budget_wire_trace", [])

    csv_buffer = StringIO()
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=[
            "scenario",
            "loss_budget",
            "retry_count",
            "outcome",
            "completion_latency_ticks",
            "response_latency_ticks",
            "packet_count",
        ],
    )
    writer.writeheader()
    writer.writerows(latency_trace)

    markdown_lines = [
        "# P2P-ICN Stress Manuscript Summary",
        "",
        f"- generated_at: `{payload.get('generated_at', 'unknown')}`",
        f"- completed scenarios: `{manuscript_summary.get('completed_scenarios')}`",
        f"- timed out scenarios: `{manuscript_summary.get('timed_out_scenarios')}`",
        f"- rejected scenarios: `{manuscript_summary.get('rejected_scenarios')}`",
        f"- max consecutive losses tolerated: `{loss_sweep.get('max_consecutive_losses_tolerated')}`",
        f"- average completed latency ticks: `{manuscript_summary.get('average_completed_latency_ticks')}`",
        f"- max completed latency ticks: `{manuscript_summary.get('max_completed_latency_ticks')}`",
        f"- average completed packet count: `{manuscript_summary.get('average_completed_packet_count')}`",
        f"- average JSON packet bytes: `{transport_profile.get('average_json_packet_bytes')}`",
        f"- average binary packet bytes: `{transport_profile.get('average_binary_packet_bytes')}`",
        f"- average binary reduction ratio: `{transport_profile.get('average_binary_reduction_ratio')}`",
        "",
        "## Loss sweep table",
        "",
        "| loss budget | outcome | completion latency | response latency | packet count |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in latency_trace:
        markdown_lines.append(
            "| {loss_budget} | {outcome} | {completion_latency_ticks} | {response_latency_ticks} | {packet_count} |".format(
                loss_budget=item["loss_budget"],
                outcome=item["outcome"],
                completion_latency_ticks=_format_tick(item["completion_latency_ticks"]),
                response_latency_ticks=_format_tick(item["response_latency_ticks"]),
                packet_count=item["packet_count"],
            )
        )

    markdown_lines.extend(
        [
            "",
            "## Transport framing profile",
            "",
            "Representative packet encodings compare canonical JSON against the Levis binary frame. This is byte-size evidence from the simulator scaffold, not a live LAN/Wi-Fi benchmark.",
            "",
            "| kind | JSON bytes | binary bytes | bytes saved | binary reduction |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for item in packet_encodings:
        markdown_lines.append(
            "| {kind} | {json_bytes} | {binary_bytes} | {bytes_saved} | {reduction_ratio:.2%} |".format(
                **item
            )
        )
    markdown_lines.extend(
        [
            "",
            "### Loss-budget wire totals",
            "",
            "| loss budget | outcome | JSON wire bytes | binary wire bytes | bytes saved | binary reduction |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in wire_trace:
        markdown_lines.append(
            "| {loss_budget} | {outcome} | {json_wire_bytes} | {binary_wire_bytes} | {bytes_saved} | {reduction_ratio:.2%} |".format(
                **item
            )
        )

    figure_payload = {
        "loss_budget": [item["loss_budget"] for item in latency_trace],
        "completion_latency_ticks": [
            item["completion_latency_ticks"] for item in latency_trace
        ],
        "response_latency_ticks": [
            item["response_latency_ticks"] for item in latency_trace
        ],
        "packet_count": [item["packet_count"] for item in latency_trace],
        "outcome": [item["outcome"] for item in latency_trace],
        "json_wire_bytes": [item["json_wire_bytes"] for item in wire_trace],
        "binary_wire_bytes": [item["binary_wire_bytes"] for item in wire_trace],
        "wire_bytes_saved": [item["bytes_saved"] for item in wire_trace],
        "average_binary_reduction_ratio": transport_profile.get(
            "average_binary_reduction_ratio"
        ),
        "packet_encodings": packet_encodings,
        "max_consecutive_losses_tolerated": loss_sweep.get(
            "max_consecutive_losses_tolerated"
        ),
        "timeout_steps": loss_sweep.get("timeout_steps"),
        "max_retries": loss_sweep.get("max_retries"),
    }

    return {
        "stress-summary.md": "\n".join(markdown_lines) + "\n",
        "loss-sweep.csv": csv_buffer.getvalue(),
        "figure-series.json": json.dumps(figure_payload, indent=2) + "\n",
        "stress-matrix.json": _matrix_json(payload),
    }


def save_stress_bundle(payload: dict, bundle_dir: Path) -> list[Path]:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    written_paths: list[Path] = []
    for relative_name, content in build_stress_bundle(payload).items():
        out_path = bundle_dir / relative_name
        out_path.write_text(content, encoding="utf-8")
        written_paths.append(out_path)
    return written_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a bounded P2P-ICN resilience matrix artifact."
    )
    parser.add_argument(
        "--mode",
        choices=("baseline", "stress"),
        default="baseline",
        help="Whether to emit the baseline scenario matrix or the richer loss/reordering stress matrix.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional explicit output path for the JSON artifact.",
    )
    parser.add_argument(
        "--bundle-dir",
        type=Path,
        help="Optional directory for manuscript-ready stress exports (Markdown summary, CSV, figure series JSON, full stress matrix JSON). Stress mode only.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    payload = run_matrix() if args.mode == "baseline" else run_stress_matrix()
    out_path = save_matrix(payload, args.output, mode=args.mode)
    bundle_paths: list[Path] = []
    if args.bundle_dir is not None:
        if args.mode != "stress":
            raise SystemExit("--bundle-dir is only supported with --mode stress")
        bundle_paths = save_stress_bundle(payload, args.bundle_dir)
    print(json.dumps(payload, indent=2))
    print(f"\nSaved results to: {out_path}")
    if bundle_paths:
        print("Saved manuscript bundle:")
        for path in bundle_paths:
            print(f"- {path}")


if __name__ == "__main__":
    main()

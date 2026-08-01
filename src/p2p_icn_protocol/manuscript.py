from __future__ import annotations

import argparse
import json
from pathlib import Path


SVG_WIDTH = 760
SVG_HEIGHT = 420
PLOT_LEFT = 84
PLOT_RIGHT = 32
PLOT_TOP = 36
PLOT_BOTTOM = 64
OUTCOME_COLORS = {
    "completed": "#1b7f3b",
    "timed_out": "#d97706",
    "rejected": "#b91c1c",
    "incomplete": "#64748b",
}


def _coerce_number_list(values: list[object]) -> list[float | None]:
    result: list[float | None] = []
    for value in values:
        if value is None:
            result.append(None)
        else:
            result.append(float(value))
    return result


def _escape(value: object) -> str:
    text = str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _axis_bounds(values: list[float]) -> tuple[float, float]:
    if not values:
        return (0.0, 1.0)
    low = min(values)
    high = max(values)
    if low == high:
        high = low + 1.0
    return (0.0 if low >= 0 else low, high)


def _point_x(index: int, total: int) -> float:
    plot_width = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT
    if total <= 1:
        return PLOT_LEFT + plot_width / 2
    return PLOT_LEFT + (plot_width * index / (total - 1))


def _point_y(value: float, low: float, high: float) -> float:
    plot_height = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM
    return PLOT_TOP + plot_height - ((value - low) / (high - low) * plot_height)


def _polyline(points: list[tuple[float, float]], color: str) -> str:
    if len(points) < 2:
        return ""
    formatted = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
    return (
        f'<polyline points="{formatted}" fill="none" stroke="{color}" '
        'stroke-width="3" stroke-linejoin="round" stroke-linecap="round" />'
    )


def _legend_icon(kind: str, *, x: float, y: float, color: str) -> str:
    if kind == "circle":
        return (
            f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5" fill="{color}" '
            'stroke="#0f172a" stroke-width="1" />'
        )
    if kind == "square":
        return (
            f'<rect x="{x - 4:.2f}" y="{y - 4:.2f}" width="8" height="8" '
            f'fill="{color}" stroke="#0f172a" stroke-width="1" />'
        )
    return (
        f'<line x1="{x - 6:.2f}" y1="{y:.2f}" x2="{x + 6:.2f}" y2="{y:.2f}" '
        f'stroke="{color}" stroke-width="3" />'
    )


def _build_categorical_chart(
    *,
    title: str,
    subtitle: str,
    x_labels: list[str],
    series: list[tuple[str, str, str, list[float | None]]],
    y_label: str,
) -> str:
    valid_values = [
        value for _, _, _, values in series for value in values if value is not None
    ]
    low, high = _axis_bounds(valid_values)
    plot_width = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT
    plot_height = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM
    pieces = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" role="img" aria-labelledby="title desc">',
        f"<title>{_escape(title)}</title>",
        f"<desc>{_escape(subtitle)}</desc>",
        '<rect width="100%" height="100%" fill="#ffffff" />',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="22" text-anchor="middle" font-size="20" font-family="Arial, sans-serif" fill="#0f172a">{_escape(title)}</text>',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="44" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">{_escape(subtitle)}</text>',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP}" x2="{PLOT_LEFT}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP + plot_height}" x2="{PLOT_LEFT + plot_width}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
    ]
    for grid_index in range(5):
        fraction = grid_index / 4
        y = PLOT_TOP + plot_height - (plot_height * fraction)
        tick_value = low + (high - low) * fraction
        pieces.append(
            f'<line x1="{PLOT_LEFT}" y1="{y:.2f}" x2="{PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    x_count = max(len(x_labels), 1)
    for index, label in enumerate(x_labels):
        x = _point_x(index, x_count)
        pieces.append(
            f'<line x1="{x:.2f}" y1="{PLOT_TOP}" x2="{x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#e2e8f0" stroke-width="1" />'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{PLOT_TOP + plot_height + 22}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{_escape(label)}</text>'
        )
    for label, color, marker, values in series:
        line_points: list[tuple[float, float]] = []
        for index, value in enumerate(values):
            if value is None:
                continue
            x = _point_x(index, x_count)
            y = _point_y(value, low, high)
            line_points.append((x, y))
            pieces.append(_legend_icon(marker, x=x, y=y, color=color))
        polyline = _polyline(line_points, color=color)
        if polyline:
            pieces.append(polyline)
    pieces.extend(
        [
            f'<text x="{SVG_WIDTH / 2:.1f}" y="{SVG_HEIGHT - 18}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a">Representative packet sample</text>',
            f'<text x="22" y="{SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 22 {SVG_HEIGHT / 2:.1f})">{_escape(y_label)}</text>',
        ]
    )
    legend_y = SVG_HEIGHT - 40
    for idx, (label, color, marker, _) in enumerate(series):
        x = PLOT_LEFT + idx * 148
        pieces.append(_legend_icon(marker, x=x, y=legend_y, color=color))
        pieces.append(
            f'<text x="{x + 10:.2f}" y="{legend_y + 4:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">{_escape(label)}</text>'
        )
    pieces.append("</svg>")
    return "\n".join(piece for piece in pieces if piece) + "\n"


def _build_chart_svg(
    *,
    title: str,
    subtitle: str,
    x_values: list[int],
    y_values: list[float | None],
    y_label: str,
    outcomes: list[str],
    tolerated_loss_budget: int,
) -> str:
    valid_values = [value for value in y_values if value is not None]
    low, high = _axis_bounds(valid_values)
    plot_width = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT
    plot_height = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM
    grid_lines = 4
    pieces = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" role="img" aria-labelledby="title desc">',
        f"<title>{_escape(title)}</title>",
        f"<desc>{_escape(subtitle)}</desc>",
        '<rect width="100%" height="100%" fill="#ffffff" />',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="22" text-anchor="middle" font-size="20" font-family="Arial, sans-serif" fill="#0f172a">{_escape(title)}</text>',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="44" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">{_escape(subtitle)}</text>',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP}" x2="{PLOT_LEFT}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP + plot_height}" x2="{PLOT_LEFT + plot_width}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
    ]
    for grid_index in range(grid_lines + 1):
        fraction = grid_index / grid_lines
        y = PLOT_TOP + plot_height - (plot_height * fraction)
        tick_value = low + (high - low) * fraction
        pieces.append(
            f'<line x1="{PLOT_LEFT}" y1="{y:.2f}" x2="{PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    line_points: list[tuple[float, float]] = []
    for index, (loss_budget, value, outcome) in enumerate(
        zip(x_values, y_values, outcomes, strict=True)
    ):
        x = _point_x(index, len(x_values))
        pieces.append(
            f'<line x1="{x:.2f}" y1="{PLOT_TOP}" x2="{x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#e2e8f0" stroke-width="1" />'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{PLOT_TOP + plot_height + 22}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#334155">{loss_budget}</text>'
        )
        if value is not None:
            y = _point_y(value, low, high)
            line_points.append((x, y))
            pieces.append(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5" fill="{OUTCOME_COLORS.get(outcome, OUTCOME_COLORS["incomplete"])}" stroke="#0f172a" stroke-width="1" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{y - 10:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f172a">{value:.1f}</text>'
            )
        else:
            timeout_y = PLOT_TOP + 18
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{timeout_y - 6:.2f}" x2="{x + 6:.2f}" y2="{timeout_y + 6:.2f}" stroke="{OUTCOME_COLORS["timed_out"]}" stroke-width="3" />'
            )
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{timeout_y + 6:.2f}" x2="{x + 6:.2f}" y2="{timeout_y - 6:.2f}" stroke="{OUTCOME_COLORS["timed_out"]}" stroke-width="3" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{timeout_y - 12:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="{OUTCOME_COLORS["timed_out"]}">timeout</text>'
            )
    tolerated_index = x_values.index(tolerated_loss_budget)
    tolerated_x = _point_x(tolerated_index, len(x_values))
    pieces.append(
        f'<line x1="{tolerated_x:.2f}" y1="{PLOT_TOP}" x2="{tolerated_x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#7c3aed" stroke-width="2" stroke-dasharray="7 5" />'
    )
    pieces.append(
        f'<text x="{tolerated_x + 8:.2f}" y="{PLOT_TOP + 16:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#6d28d9">tolerated loss ceiling</text>'
    )
    polyline = _polyline(line_points, color="#2563eb")
    if polyline:
        pieces.append(polyline)
    pieces.extend(
        [
            f'<text x="{SVG_WIDTH / 2:.1f}" y="{SVG_HEIGHT - 18}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a">Consecutive response losses before recovery attempt</text>',
            f'<text x="22" y="{SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 22 {SVG_HEIGHT / 2:.1f})">{_escape(y_label)}</text>',
        ]
    )
    legend_y = SVG_HEIGHT - 40
    legend_items = [("completed", "completed"), ("timed_out", "timed out")]
    for item_index, (key, label) in enumerate(legend_items):
        x = PLOT_LEFT + item_index * 128
        pieces.append(
            f'<circle cx="{x:.2f}" cy="{legend_y:.2f}" r="5" fill="{OUTCOME_COLORS[key]}" stroke="#0f172a" stroke-width="1" />'
        )
        pieces.append(
            f'<text x="{x + 10:.2f}" y="{legend_y + 4:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">{label}</text>'
        )
    pieces.append("</svg>")
    return "\n".join(pieces) + "\n"


def _build_stress_figure_pack(payload: dict) -> dict[str, str]:
    loss_budget = [int(value) for value in payload["loss_budget"]]
    completion_latency = _coerce_number_list(payload["completion_latency_ticks"])
    response_latency = _coerce_number_list(payload["response_latency_ticks"])
    packet_count = _coerce_number_list(payload["packet_count"])
    json_wire_bytes = _coerce_number_list(payload.get("json_wire_bytes", []))
    binary_wire_bytes = _coerce_number_list(payload.get("binary_wire_bytes", []))
    outcomes = [str(value) for value in payload["outcome"]]
    max_losses = int(payload["max_consecutive_losses_tolerated"])
    timeout_steps = int(payload["timeout_steps"])
    max_retries = int(payload["max_retries"])
    average_binary_reduction_ratio = float(
        payload.get("average_binary_reduction_ratio", 0.0)
    )

    latency_chart = build_latency_chart(
        loss_budget=loss_budget,
        completion_latency=completion_latency,
        response_latency=response_latency,
        outcomes=outcomes,
        tolerated_loss_budget=max_losses,
        timeout_steps=timeout_steps,
        max_retries=max_retries,
    )
    packet_chart = _build_chart_svg(
        title="P2P-ICN packet cost under consecutive response loss",
        subtitle=(
            f"Stress sweep packet counts. Protocol tolerates up to {max_losses} consecutive losses "
            f"before timeout (timeout_steps={timeout_steps}, max_retries={max_retries})."
        ),
        x_values=loss_budget,
        y_values=packet_count,
        y_label="Packets observed",
        outcomes=outcomes,
        tolerated_loss_budget=max_losses,
    )
    wire_chart = build_wire_bytes_chart(
        loss_budget=loss_budget,
        json_wire_bytes=json_wire_bytes,
        binary_wire_bytes=binary_wire_bytes,
        outcomes=outcomes,
        tolerated_loss_budget=max_losses,
        average_binary_reduction_ratio=average_binary_reduction_ratio,
    )
    notes = [
        "# Figure notes",
        "",
        "- These figures are generated from the deterministic `figure-series.json` stress bundle export.",
        "- Evidence depth is currently bounded to four loss-budget points (0-3) plus the separate adversarial reject cases captured in the main JSON artifact.",
        f"- The current sweep shows successful completion through loss budget {max_losses}; loss budget {max_losses + 1} times out rather than completing.",
        f"- Binary framing averages {average_binary_reduction_ratio:.2%} fewer bytes than canonical JSON across the representative packet set included in the stress export.",
        "- These artifacts are manuscript-ready visuals for the simulator lane, not yet a LAN/Wi-Fi runtime benchmark.",
        "",
    ]
    return {
        "loss-latency.svg": latency_chart,
        "packet-count.svg": packet_chart,
        "wire-bytes.svg": wire_chart,
        "figure-notes.md": "\n".join(notes),
    }


def _build_transport_figure_pack(payload: dict) -> dict[str, str]:
    mode_summary = payload["mode_summary"]
    per_sample_wire_bytes = payload["per_sample_wire_bytes"]
    per_sample_round_trip_ns = payload["per_sample_round_trip_ns"]
    notes = payload["notes"]
    headline_comparisons = payload["headline_comparisons"]
    assert isinstance(mode_summary, list)
    assert isinstance(per_sample_wire_bytes, list)
    assert isinstance(per_sample_round_trip_ns, list)
    assert isinstance(notes, dict)
    assert isinstance(headline_comparisons, dict)

    sample_labels = [str(row["sample"]) for row in per_sample_wire_bytes]
    wire_chart = _build_categorical_chart(
        title="P2P-ICN transport wire bytes by packet sample",
        subtitle=(
            "Host-local transport benchmark figure-series export; Levis binary framing "
            "compared with authenticated-envelope overhead."
        ),
        x_labels=sample_labels,
        series=[
            (
                "Levis",
                "#2563eb",
                "circle",
                [float(row.get("levis", 0.0)) for row in per_sample_wire_bytes],
            ),
            (
                "Auth Levis",
                "#d97706",
                "square",
                [
                    float(row.get("authenticated_levis", 0.0))
                    for row in per_sample_wire_bytes
                ],
            ),
        ],
        y_label="Average wire bytes",
    )
    round_trip_chart = _build_categorical_chart(
        title="P2P-ICN codec round-trip cost by packet sample",
        subtitle=(
            "Microbenchmark figure-series export: codec-only encode/decode round-trip cost stays host-local and excludes live network transport."
        ),
        x_labels=[str(row["sample"]) for row in per_sample_round_trip_ns],
        series=[
            (
                "Levis",
                "#2563eb",
                "circle",
                [float(row.get("levis", 0.0)) for row in per_sample_round_trip_ns],
            ),
            (
                "Auth Levis",
                "#d97706",
                "square",
                [
                    float(row.get("authenticated_levis", 0.0))
                    for row in per_sample_round_trip_ns
                ],
            ),
        ],
        y_label="Average round-trip ns",
    )

    pack = {
        "transport-wire-bytes.svg": wire_chart,
        "transport-round-trip.svg": round_trip_chart,
    }

    loopback_summary = payload.get("loopback_summary")
    loopback_percentiles = payload.get("loopback_per_sample_round_trip_percentiles")
    loopback_throughput = payload.get("loopback_per_sample_throughput_bytes_per_second")
    loopback_comparisons = payload.get("loopback_headline_comparisons")
    if isinstance(loopback_percentiles, list) and isinstance(loopback_throughput, list):
        latency_chart = _build_categorical_chart(
            title="P2P-ICN localhost p95 latency by packet sample",
            subtitle=(
                "Localhost TCP echo benchmark on 127.0.0.1; this captures single-host socket overhead rather than LAN/Wi-Fi deployment latency."
            ),
            x_labels=[str(row["sample"]) for row in loopback_percentiles],
            series=[
                (
                    "Levis p95",
                    "#2563eb",
                    "circle",
                    [
                        float(row.get("levis_p95_ns", 0.0))
                        for row in loopback_percentiles
                    ],
                ),
                (
                    "Auth Levis p95",
                    "#d97706",
                    "square",
                    [
                        float(row.get("authenticated_levis_p95_ns", 0.0))
                        for row in loopback_percentiles
                    ],
                ),
            ],
            y_label="p95 round-trip ns",
        )
        throughput_chart = _build_categorical_chart(
            title="P2P-ICN localhost throughput by packet sample",
            subtitle=(
                "Bounded localhost loopback throughput from the transport benchmark bundle; useful for protocol-note figures without overclaiming beyond a single host."
            ),
            x_labels=[str(row["sample"]) for row in loopback_throughput],
            series=[
                (
                    "Levis",
                    "#2563eb",
                    "circle",
                    [float(row.get("levis", 0.0)) for row in loopback_throughput],
                ),
                (
                    "Auth Levis",
                    "#d97706",
                    "square",
                    [
                        float(row.get("authenticated_levis", 0.0))
                        for row in loopback_throughput
                    ],
                ),
            ],
            y_label="Throughput bytes/s",
        )
        pack["loopback-latency-p95.svg"] = latency_chart
        pack["loopback-throughput.svg"] = throughput_chart

    summary_row_count = (
        len(loopback_summary) if isinstance(loopback_summary, list) else 0
    )
    loopback_note = ""
    if isinstance(loopback_comparisons, dict):
        loopback_note = f"- The localhost loopback bundle preserves authenticated-envelope integrity on the same 127.0.0.1 socket path."
    figure_notes = [
        "# Figure notes",
        "",
        "- These figures are generated from the transport benchmark `figure-series.json` export so protocol notes can cite the checked-in benchmark bundle directly.",
        f"- Scope: {notes['scope']}",
        f"- Security boundary: {notes['security_boundary']}",
        (
            "- Levis binary framing is compared against authenticated-envelope overhead "
            "across the representative packet corpus."
        ),
        (
            "- The authenticated envelope adds explicit integrity/anti-replay overhead "
            "that should be budgeted when lifting the protocol into a real transport stack."
        ),
    ]
    if loopback_note:
        figure_notes.append(loopback_note)
    if summary_row_count:
        figure_notes.append(
            f"- The same bundle now includes {summary_row_count} localhost loopback mode summaries so publication-supporting figures can stay synchronized with the tracked CSV/JSON artifacts."
        )
    pack["figure-notes.md"] = "\n".join(figure_notes) + "\n"
    return pack


def build_figure_pack(payload: dict) -> dict[str, str]:
    if "loss_budget" in payload:
        return _build_stress_figure_pack(payload)
    if "mode_summary" in payload and "per_sample_wire_bytes" in payload:
        return _build_transport_figure_pack(payload)
    raise ValueError("unsupported figure-series payload")


def build_latency_chart(
    *,
    loss_budget: list[int],
    completion_latency: list[float | None],
    response_latency: list[float | None],
    outcomes: list[str],
    tolerated_loss_budget: int,
    timeout_steps: int,
    max_retries: int,
) -> str:
    valid_values = [
        value for value in [*completion_latency, *response_latency] if value is not None
    ]
    low, high = _axis_bounds(valid_values)
    plot_width = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT
    plot_height = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM
    pieces = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" role="img" aria-labelledby="title desc">',
        "<title>P2P-ICN resilience latency sweep</title>",
        (
            "<desc>"
            + _escape(
                f"Completion and first-response latency under deterministic loss budgets; tolerated ceiling={tolerated_loss_budget}, timeout_steps={timeout_steps}, max_retries={max_retries}."
            )
            + "</desc>"
        ),
        '<rect width="100%" height="100%" fill="#ffffff" />',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="22" text-anchor="middle" font-size="20" font-family="Arial, sans-serif" fill="#0f172a">P2P-ICN resilience latency sweep</text>',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="44" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">Deterministic stress bundle from figure-series.json; timeout after loss budget {tolerated_loss_budget + 1}.</text>',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP}" x2="{PLOT_LEFT}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP + plot_height}" x2="{PLOT_LEFT + plot_width}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
    ]
    for grid_index in range(5):
        fraction = grid_index / 4
        y = PLOT_TOP + plot_height - (plot_height * fraction)
        tick_value = low + (high - low) * fraction
        pieces.append(
            f'<line x1="{PLOT_LEFT}" y1="{y:.2f}" x2="{PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    completion_points: list[tuple[float, float]] = []
    response_points: list[tuple[float, float]] = []
    for index, (budget, comp, resp, outcome) in enumerate(
        zip(loss_budget, completion_latency, response_latency, outcomes, strict=True)
    ):
        x = _point_x(index, len(loss_budget))
        pieces.append(
            f'<line x1="{x:.2f}" y1="{PLOT_TOP}" x2="{x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#e2e8f0" stroke-width="1" />'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{PLOT_TOP + plot_height + 22}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#334155">{budget}</text>'
        )
        if comp is not None:
            y = _point_y(comp, low, high)
            completion_points.append((x, y))
            pieces.append(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5" fill="#2563eb" stroke="#0f172a" stroke-width="1" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{y - 12:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#1e3a8a">{comp:.1f}</text>'
            )
        if resp is not None:
            y = _point_y(resp, low, high)
            response_points.append((x, y))
            pieces.append(
                f'<rect x="{x - 4:.2f}" y="{y - 4:.2f}" width="8" height="8" fill="#0f766e" stroke="#0f172a" stroke-width="1" />'
            )
        if comp is None and outcome == "timed_out":
            timeout_y = PLOT_TOP + 18
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{timeout_y - 6:.2f}" x2="{x + 6:.2f}" y2="{timeout_y + 6:.2f}" stroke="{OUTCOME_COLORS["timed_out"]}" stroke-width="3" />'
            )
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{timeout_y + 6:.2f}" x2="{x + 6:.2f}" y2="{timeout_y - 6:.2f}" stroke="{OUTCOME_COLORS["timed_out"]}" stroke-width="3" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{timeout_y - 12:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="{OUTCOME_COLORS["timed_out"]}">timeout</text>'
            )
    tolerated_index = loss_budget.index(tolerated_loss_budget)
    tolerated_x = _point_x(tolerated_index, len(loss_budget))
    pieces.append(
        f'<line x1="{tolerated_x:.2f}" y1="{PLOT_TOP}" x2="{tolerated_x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#7c3aed" stroke-width="2" stroke-dasharray="7 5" />'
    )
    pieces.append(
        f'<text x="{tolerated_x + 8:.2f}" y="{PLOT_TOP + 16:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#6d28d9">tolerated loss ceiling</text>'
    )
    pieces.append(_polyline(completion_points, color="#2563eb"))
    pieces.append(_polyline(response_points, color="#0f766e"))
    pieces.extend(
        [
            f'<text x="{SVG_WIDTH / 2:.1f}" y="{SVG_HEIGHT - 18}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a">Consecutive response losses before recovery attempt</text>',
            f'<text x="22" y="{SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 22 {SVG_HEIGHT / 2:.1f})">Latency (ticks)</text>',
        ]
    )
    legend_y = SVG_HEIGHT - 40
    legend = [
        ("circle", "#2563eb", "completion latency"),
        ("square", "#0f766e", "response latency"),
        ("line", "#7c3aed", "loss ceiling"),
        ("cross", OUTCOME_COLORS["timed_out"], "timed out"),
    ]
    for idx, (kind, color, label) in enumerate(legend):
        x = PLOT_LEFT + idx * 136
        if kind == "circle":
            pieces.append(
                f'<circle cx="{x:.2f}" cy="{legend_y:.2f}" r="5" fill="{color}" stroke="#0f172a" stroke-width="1" />'
            )
        elif kind == "square":
            pieces.append(
                f'<rect x="{x - 4:.2f}" y="{legend_y - 4:.2f}" width="8" height="8" fill="{color}" stroke="#0f172a" stroke-width="1" />'
            )
        elif kind == "line":
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{legend_y:.2f}" x2="{x + 6:.2f}" y2="{legend_y:.2f}" stroke="{color}" stroke-width="2" stroke-dasharray="7 5" />'
            )
        else:
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{legend_y - 6:.2f}" x2="{x + 6:.2f}" y2="{legend_y + 6:.2f}" stroke="{color}" stroke-width="3" />'
            )
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{legend_y + 6:.2f}" x2="{x + 6:.2f}" y2="{legend_y - 6:.2f}" stroke="{color}" stroke-width="3" />'
            )
        pieces.append(
            f'<text x="{x + 10:.2f}" y="{legend_y + 4:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">{_escape(label)}</text>'
        )
    pieces.append("</svg>")
    return "\n".join(piece for piece in pieces if piece) + "\n"


def build_wire_bytes_chart(
    *,
    loss_budget: list[int],
    json_wire_bytes: list[float | None],
    binary_wire_bytes: list[float | None],
    outcomes: list[str],
    tolerated_loss_budget: int,
    average_binary_reduction_ratio: float,
) -> str:
    valid_values = [
        value for value in [*json_wire_bytes, *binary_wire_bytes] if value is not None
    ]
    low, high = _axis_bounds(valid_values)
    plot_width = SVG_WIDTH - PLOT_LEFT - PLOT_RIGHT
    plot_height = SVG_HEIGHT - PLOT_TOP - PLOT_BOTTOM
    pieces = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" role="img" aria-labelledby="title desc">',
        "<title>P2P-ICN JSON vs binary wire bytes</title>",
        (
            "<desc>"
            + _escape(
                f"Estimated total wire bytes for deterministic loss-budget scenarios, comparing canonical JSON and compact binary framing; average binary reduction ratio={average_binary_reduction_ratio:.2%}."
            )
            + "</desc>"
        ),
        '<rect width="100%" height="100%" fill="#ffffff" />',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="22" text-anchor="middle" font-size="20" font-family="Arial, sans-serif" fill="#0f172a">P2P-ICN JSON vs binary wire bytes</text>',
        f'<text x="{SVG_WIDTH / 2:.1f}" y="44" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">Deterministic loss-budget totals; binary framing averages {average_binary_reduction_ratio:.2%} fewer bytes on representative packets.</text>',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP}" x2="{PLOT_LEFT}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
        f'<line x1="{PLOT_LEFT}" y1="{PLOT_TOP + plot_height}" x2="{PLOT_LEFT + plot_width}" y2="{PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
    ]
    for grid_index in range(5):
        fraction = grid_index / 4
        y = PLOT_TOP + plot_height - (plot_height * fraction)
        tick_value = low + (high - low) * fraction
        pieces.append(
            f'<line x1="{PLOT_LEFT}" y1="{y:.2f}" x2="{PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    json_points: list[tuple[float, float]] = []
    binary_points: list[tuple[float, float]] = []
    for index, (budget, json_value, binary_value, outcome) in enumerate(
        zip(loss_budget, json_wire_bytes, binary_wire_bytes, outcomes, strict=True)
    ):
        x = _point_x(index, len(loss_budget))
        pieces.append(
            f'<line x1="{x:.2f}" y1="{PLOT_TOP}" x2="{x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#e2e8f0" stroke-width="1" />'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{PLOT_TOP + plot_height + 22}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#334155">{budget}</text>'
        )
        if json_value is not None:
            json_y = _point_y(json_value, low, high)
            json_points.append((x, json_y))
            pieces.append(
                f'<circle cx="{x:.2f}" cy="{json_y:.2f}" r="5" fill="#2563eb" stroke="#0f172a" stroke-width="1" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{json_y - 12:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#1e3a8a">{json_value:.0f}</text>'
            )
        if binary_value is not None:
            binary_y = _point_y(binary_value, low, high)
            binary_points.append((x, binary_y))
            pieces.append(
                f'<rect x="{x - 4:.2f}" y="{binary_y - 4:.2f}" width="8" height="8" fill="#0f766e" stroke="#0f172a" stroke-width="1" />'
            )
            pieces.append(
                f'<text x="{x:.2f}" y="{binary_y + 16:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f766e">{binary_value:.0f}</text>'
            )
        if json_value is None and outcome == "timed_out":
            timeout_y = PLOT_TOP + 18
            pieces.append(
                f'<text x="{x:.2f}" y="{timeout_y - 10:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="{OUTCOME_COLORS["timed_out"]}">timeout path</text>'
            )
    tolerated_x = _point_x(loss_budget.index(tolerated_loss_budget), len(loss_budget))
    pieces.append(
        f'<line x1="{tolerated_x:.2f}" y1="{PLOT_TOP}" x2="{tolerated_x:.2f}" y2="{PLOT_TOP + plot_height}" stroke="#7c3aed" stroke-width="2" stroke-dasharray="7 5" />'
    )
    pieces.append(
        f'<text x="{tolerated_x + 8:.2f}" y="{PLOT_TOP + 16:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#6d28d9">tolerated loss ceiling</text>'
    )
    pieces.append(_polyline(json_points, color="#2563eb"))
    pieces.append(_polyline(binary_points, color="#0f766e"))
    pieces.extend(
        [
            f'<text x="{SVG_WIDTH / 2:.1f}" y="{SVG_HEIGHT - 18}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a">Consecutive response losses before recovery attempt</text>',
            f'<text x="22" y="{SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="13" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 22 {SVG_HEIGHT / 2:.1f})">Estimated wire bytes</text>',
        ]
    )
    legend_y = SVG_HEIGHT - 40
    legend = [
        ("circle", "#2563eb", "JSON bytes"),
        ("square", "#0f766e", "binary bytes"),
        ("line", "#7c3aed", "loss ceiling"),
    ]
    for idx, (kind, color, label) in enumerate(legend):
        x = PLOT_LEFT + idx * 148
        if kind == "circle":
            pieces.append(
                f'<circle cx="{x:.2f}" cy="{legend_y:.2f}" r="5" fill="{color}" stroke="#0f172a" stroke-width="1" />'
            )
        elif kind == "square":
            pieces.append(
                f'<rect x="{x - 4:.2f}" y="{legend_y - 4:.2f}" width="8" height="8" fill="{color}" stroke="#0f172a" stroke-width="1" />'
            )
        else:
            pieces.append(
                f'<line x1="{x - 6:.2f}" y1="{legend_y:.2f}" x2="{x + 6:.2f}" y2="{legend_y:.2f}" stroke="{color}" stroke-width="2" stroke-dasharray="7 5" />'
            )
        pieces.append(
            f'<text x="{x + 10:.2f}" y="{legend_y + 4:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">{_escape(label)}</text>'
        )
    pieces.append("</svg>")
    return "\n".join(piece for piece in pieces if piece) + "\n"


def save_figure_pack(payload: dict, output_dir: Path) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for relative_name, content in build_figure_pack(payload).items():
        path = output_dir / relative_name
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render manuscript-ready SVG figures from a P2P-ICN figure-series export."
    )
    parser.add_argument("input", type=Path, help="Path to figure-series.json")
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Directory to write SVG/notes outputs into",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    payload = json.loads(args.input.read_text(encoding="utf-8"))
    written = save_figure_pack(payload, args.output_dir)
    print(f"Rendered manuscript figures from: {args.input}")
    for path in written:
        print(f"- {path}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
LANE_ROOT = REPO_ROOT / "research" / "inbox" / "P2P-ICN"
SIM_ROOT = LANE_ROOT / "sim"
ARTIFACTS_ROOT = LANE_ROOT / "artifacts" / "live_llm"
DEFAULT_DATED_NOTE_OUTPUT = (
    SIM_ROOT
    / "results"
    / f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}-p2p-live-claim-boundary-note.json"
)
DEFAULT_SUMMARY_OUTPUT = ARTIFACTS_ROOT / "latest.json"
DEFAULT_NOTE_OUTPUT = ARTIFACTS_ROOT / "latest_note.json"

CASE_LABELS = {
    "overall-manuscript-positioning": "overall manuscript positioning",
    "transport-framing-claim-boundary": "transport framing interpretation",
    "security-boundary-positioning": "security-boundary positioning",
}
GAP_TEXT = {
    "heterogeneous_live_validation_missing": "heterogeneous live validation missing",
    "authenticated_first_packet_provenance_missing": "authenticated first-packet provenance missing",
    "constrained_device_resource_measurements_missing": "constrained-device resource measurements missing",
    "none": "no major missing-evidence blocker",
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _normalize(path_text: str) -> Path:
    path = Path(path_text)
    if path.is_absolute():
        return path
    return REPO_ROOT / path


def _relative_to_repo(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _latest_artifact_dir() -> Path:
    candidates = [
        path
        for path in ARTIFACTS_ROOT.iterdir()
        if path.is_dir() and (path / "metadata.json").exists()
    ]
    if not candidates:
        raise FileNotFoundError(
            f"No completed live LLM artifact directories found under {ARTIFACTS_ROOT}"
        )
    return max(candidates, key=lambda path: path.name)


def _dominant_label(counts: dict[str, int]) -> str:
    if not counts:
        return "unknown"
    return max(sorted(counts), key=lambda label: counts[label])


def _case_summary(entry: dict[str, Any]) -> dict[str, Any]:
    response = entry["response"]
    return {
        "case_id": entry["case_id"],
        "case_label": CASE_LABELS[entry["case_id"]],
        "focus": entry["focus"],
        "claim_label": response["claim_label"],
        "primary_gap": response["primary_gap"],
        "primary_gap_text": GAP_TEXT[response["primary_gap"]],
        "target_section": response["target_section"],
        "tighten_limitations": bool(response["tighten_limitations"]),
        "recommended_edit": response["recommended_edit"],
        "confidence": float(response["confidence"]),
        "rationale": response["rationale"],
    }


def build_summary(*, artifact_dir: Path) -> dict[str, Any]:
    metadata = _load_json(artifact_dir / "metadata.json")
    aggregate = _load_json(artifact_dir / "aggregate_metrics.json")
    outputs = _load_json(artifact_dir / "outputs.json")
    case_summaries = [_case_summary(entry) for entry in outputs]
    return {
        "generated_at": metadata["utc_timestamp"],
        "artifact_dir": metadata["artifact_dir"],
        "provider": metadata["provider"],
        "model": metadata["model"],
        "baseline_commit": metadata["baseline_commit"],
        "harness_script": metadata["harness_script"],
        "command_template": metadata["command_template"],
        "source_inputs": metadata["source_inputs"],
        "aggregate": aggregate,
        "case_summaries": case_summaries,
    }


def build_note(*, summary: dict[str, Any]) -> dict[str, Any]:
    case_map = {case["case_id"]: case for case in summary["case_summaries"]}
    aggregate = summary["aggregate"]

    dominant_claim = _dominant_label(aggregate.get("claim_counts", {}))
    dominant_gap = _dominant_label(aggregate.get("primary_gap_counts", {}))
    dominant_section = _dominant_label(aggregate.get("target_section_counts", {}))

    note = {
        "generated_at": summary["generated_at"],
        "artifact_dir": summary["artifact_dir"],
        "provider": summary["provider"],
        "model": summary["model"],
        "baseline_commit": summary["baseline_commit"],
        "harness_script": summary["harness_script"],
        "command_template": summary["command_template"],
        "source_inputs": summary["source_inputs"],
        "case_count": aggregate["case_count"],
        "claim_counts": aggregate["claim_counts"],
        "primary_gap_counts": aggregate["primary_gap_counts"],
        "target_section_counts": aggregate["target_section_counts"],
        "tighten_limitations_count": aggregate["tighten_limitations_count"],
        "mean_confidence": float(aggregate["mean_confidence"]),
        "mean_confidence_text": f"{float(aggregate['mean_confidence']):.4f}",
        "dominant_claim_label": dominant_claim,
        "dominant_primary_gap": dominant_gap,
        "dominant_primary_gap_text": GAP_TEXT.get(dominant_gap, dominant_gap),
        "dominant_target_section": dominant_section,
        "all_cases_tighten_limitations": (
            aggregate["tighten_limitations_count"] == aggregate["case_count"]
        ),
        "overall_case_primary_gap": case_map["overall-manuscript-positioning"][
            "primary_gap"
        ],
        "overall_case_primary_gap_text": case_map["overall-manuscript-positioning"][
            "primary_gap_text"
        ],
        "overall_case_recommended_edit": case_map["overall-manuscript-positioning"][
            "recommended_edit"
        ],
        "transport_case_primary_gap": case_map["transport-framing-claim-boundary"][
            "primary_gap"
        ],
        "transport_case_primary_gap_text": case_map["transport-framing-claim-boundary"][
            "primary_gap_text"
        ],
        "transport_case_recommended_edit": case_map["transport-framing-claim-boundary"][
            "recommended_edit"
        ],
        "security_case_primary_gap": case_map["security-boundary-positioning"][
            "primary_gap"
        ],
        "security_case_primary_gap_text": case_map["security-boundary-positioning"][
            "primary_gap_text"
        ],
        "security_case_recommended_edit": case_map["security-boundary-positioning"][
            "recommended_edit"
        ],
        "case_summaries": summary["case_summaries"],
        "live_probe_note": (
            "This API-backed live reviewer-simulation probe checks whether the current P2P-ICN manuscript claims outrun their archived evidence packet. "
            "The outputs should be read as a reproducible claim-boundary audit over existing manuscript evidence, not as new transport or security measurements."
        ),
        "manuscript_action_note": (
            "Use the dominant claim label and case-specific blockers to keep deployment wording conditional on authenticated first-packet provenance, broader live validation, and constrained-device measurements, while framing binary benefits as bounded wire-byte reductions."
        ),
        "bounded_scope_note": (
            "This note summarizes one-turn live LLM review outputs over three evidence packets extracted from the current manuscript revision. "
            "It does not add new LAN/Wi-Fi experiments, multi-hop transport data, or constrained-device energy measurements."
        ),
    }
    return note


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Summarize the latest P2P-ICN live claim-boundary artifact into a dated note "
            "plus stable latest.json/latest_note.json outputs."
        )
    )
    parser.add_argument(
        "--artifact-dir",
        help=(
            "Workspace-relative or absolute path to artifacts/live_llm/<timestamp>/ "
            "(default: latest completed artifact directory)."
        ),
    )
    parser.add_argument(
        "--dated-output",
        default=str(DEFAULT_DATED_NOTE_OUTPUT.relative_to(REPO_ROOT)),
        help="Workspace-relative or absolute output JSON path for the dated manuscript-facing note.",
    )
    parser.add_argument(
        "--summary-output",
        default=str(DEFAULT_SUMMARY_OUTPUT.relative_to(REPO_ROOT)),
        help="Workspace-relative or absolute output JSON path for stable latest.json.",
    )
    parser.add_argument(
        "--note-output",
        default=str(DEFAULT_NOTE_OUTPUT.relative_to(REPO_ROOT)),
        help="Workspace-relative or absolute output JSON path for stable latest_note.json.",
    )
    args = parser.parse_args()

    artifact_dir = (
        _normalize(args.artifact_dir) if args.artifact_dir else _latest_artifact_dir()
    )
    dated_output = _normalize(args.dated_output)
    summary_output = _normalize(args.summary_output)
    note_output = _normalize(args.note_output)
    dated_output.parent.mkdir(parents=True, exist_ok=True)
    summary_output.parent.mkdir(parents=True, exist_ok=True)
    note_output.parent.mkdir(parents=True, exist_ok=True)

    summary = build_summary(artifact_dir=artifact_dir)
    note = build_note(summary=summary)

    dated_output.write_text(json.dumps(note, indent=2) + "\n", encoding="utf-8")
    summary_output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    note_output.write_text(json.dumps(note, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "artifact_dir": _relative_to_repo(artifact_dir),
                "dated_output": _relative_to_repo(dated_output),
                "summary_output": _relative_to_repo(summary_output),
                "note_output": _relative_to_repo(note_output),
                "case_count": note["case_count"],
                "dominant_claim_label": note["dominant_claim_label"],
                "dominant_primary_gap": note["dominant_primary_gap"],
                "mean_confidence": note["mean_confidence"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

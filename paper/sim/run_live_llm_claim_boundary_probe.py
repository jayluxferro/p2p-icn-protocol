#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parents[4]
LANE_ROOT = WORKSPACE_ROOT / "research" / "inbox" / "P2P-ICN"
MANUSCRIPT_PATH = LANE_ROOT / "P2P-ICN.tex"
DEFAULT_PROVIDER = "openai-codex"
DEFAULT_MODEL = "gpt-5.4"


def _git_baseline() -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=WORKSPACE_ROOT,
        text=True,
    ).strip()


def _slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _extract_last_valid_json_block(text: str) -> str:
    decoder = json.JSONDecoder()
    last_valid: str | None = None
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            _, end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        last_valid = text[index : index + end]
    if last_valid is None:
        raise ValueError("No valid JSON object found in model output")
    return last_valid


def _build_cases() -> list[dict[str, Any]]:
    return [
        {
            "case_id": "overall-manuscript-positioning",
            "focus": "What is the strongest defensible paper position given the current P2P-ICN artifact set?",
            "evidence_packet": {
                "paper_scope": "Peer-to-peer IoT communication via an ICN-inspired multicast protocol implemented as a runnable packet scaffold.",
                "positive_evidence": {
                    "earlier_live_device_benchmark": "The paper retains an earlier LAN/Wi-Fi latency benchmark for protocol comparison.",
                    "deterministic_stress_bundle": {
                        "loss_budget_0": "completed in 2 ticks with 3 packets",
                        "loss_budget_1": "completed in 6 ticks with 4 packets",
                        "loss_budget_2": "completed in 10 ticks with 5 packets",
                        "loss_budget_3": "timed out after retransmission budget exhaustion",
                        "adversarial_reject_cases": [
                            "acknowledgment arriving before active response is rejected after retry",
                            "conflicting duplicate response is rejected after retry succeeds",
                            "replayed response after completed flow is rejected",
                            "stale response from an older completed flow is rejected even when a new exchange reuses the same sequence number under a distinct flow identity"
                        ]
                    },
                    "transport_metrics": {
                        "stress_bundle_packet_bytes": {
                            "json_average": 177.25,
                            "binary_average": 99.75,
                            "binary_reduction_percent": 44.02
                        },
                        "authenticated_loopback": {
                            "json_wire_bytes": 760.58,
                            "binary_wire_bytes": 608.98,
                            "json_mean_rtt_us": 120.34,
                            "binary_mean_rtt_us": 117.76,
                            "json_p95_us": 138.68,
                            "binary_p95_us": 140.08
                        }
                    }
                },
                "known_boundaries": [
                    "Deterministic stress scenarios are simulator-derived, not a broad stochastic network evaluation.",
                    "The authenticated transport benchmark is a single-host localhost loopback measurement rather than a heterogeneous LAN/Wi-Fi deployment.",
                    "Checksum validation and flow binding do not authenticate the first valid-looking packet on their own.",
                    "The manuscript does not yet report constrained-device energy, memory, or long-duration throughput measurements."
                ]
            },
        },
        {
            "case_id": "transport-framing-claim-boundary",
            "focus": "How should the manuscript phrase the binary-framing benefit without overstating the evidence?",
            "evidence_packet": {
                "stress_bundle_bytes": {
                    "json_average_packet_bytes": 177.25,
                    "binary_average_packet_bytes": 99.75,
                    "binary_reduction_percent": 44.02,
                    "completed_loss_budget_wire_bytes": {
                        "loss_budget_0": {"json": 552, "binary": 321},
                        "loss_budget_1": {"json": 745, "binary": 436},
                        "loss_budget_2": {"json": 938, "binary": 551}
                    }
                },
                "loopback_transport_modes": {
                    "json": {"wire_bytes": 302.4, "mean_rtt_us": 91.14, "p95_us": 116.67},
                    "binary": {"wire_bytes": 224.6, "mean_rtt_us": 88.54, "p95_us": 102.02},
                    "authenticated_json": {"wire_bytes": 760.58, "mean_rtt_us": 120.34, "p95_us": 138.68},
                    "authenticated_binary": {"wire_bytes": 608.98, "mean_rtt_us": 117.76, "p95_us": 140.08}
                },
                "interpretation_guardrails": [
                    "Binary framing clearly reduces wire bytes in both the deterministic stress bundle and the bounded loopback benchmark.",
                    "Authenticated binary improves mean loopback latency slightly but worsens p95 relative to authenticated JSON.",
                    "No multi-hop, wireless-contention, or gateway-mediated transport path is included in this benchmark."
                ]
            },
        },
        {
            "case_id": "security-boundary-positioning",
            "focus": "How should the manuscript position its current security claim boundary?",
            "evidence_packet": {
                "provided_controls": [
                    "explicit flow-identity and request-name binding for active request/response/ack exchanges",
                    "bounded cache of recently completed flow identities for stale replay rejection",
                    "checksum verification for payload mismatches or corruption",
                    "conflicting duplicate-response rejection"
                ],
                "validated_behaviors": [
                    "reordered acknowledgment rejection after retry",
                    "conflicting duplicate-response rejection after retry succeeds",
                    "stale replay rejection after flow completion",
                    "stale response rejection under sequence reuse with a distinct flow identity"
                ],
                "explicit_non_claims": [
                    "The current scaffold does not authenticate the first valid-looking packet on its own.",
                    "Production deployment still depends on layered DTLS/object-security style protections for authenticated provenance.",
                    "The artifact set does not include a heterogeneous attacker testbed or compromised-device evaluation."
                ]
            },
        },
    ]


def _prompt_for_case(case: dict[str, Any]) -> str:
    evidence_json = json.dumps(case["evidence_packet"], indent=2, sort_keys=True)
    return f"""You are participating in a bounded manuscript-claims audit for an IoT networking/security paper. Review only the supplied evidence packet and classify the strongest claim level it supports.

Return strict JSON only with this schema:
{{
  \"case_id\": \"{case['case_id']}\",
  \"claim_label\": \"prototype_only|bounded_transport_or_security_signal|deployment_ready\",
  \"primary_gap\": \"heterogeneous_live_validation_missing|authenticated_first_packet_provenance_missing|constrained_device_resource_measurements_missing|none\",
  \"target_section\": \"methods|results|limitations|conclusion\",
  \"tighten_limitations\": true,
  \"recommended_edit\": \"<=40 words, manuscript action only\",
  \"rationale\": \"<=60 words, conservative and evidence-bound\",
  \"confidence\": 0.0
}}

Claim-label definitions:
- prototype_only: supports a reproducible scaffold or artifact-bound note, but not a substantive transport/security claim.
- bounded_transport_or_security_signal: supports limited claims about transport-byte trade-offs, timeout/replay handling, or prototype behavior under the stated bounded scenarios.
- deployment_ready: strong enough to guide operational adoption decisions.

Primary-gap definitions:
- heterogeneous_live_validation_missing: broader live network validation is the main blocker.
- authenticated_first_packet_provenance_missing: the main blocker is missing authenticated provenance for the first valid-looking packet or equivalent endpoint identity proof.
- constrained_device_resource_measurements_missing: the main blocker is missing device-side energy, memory, or longer-run throughput evidence.
- none: use only if the chosen claim level truly has no major blocker.

Important constraints:
- Be conservative.
- Do not invent experiments.
- Prefer limitations or conclusion edits when the packet is clearly bounded.
- Return JSON only, with no markdown fences.

Case focus: {case['focus']}
Evidence packet:
{evidence_json}
"""


def _command_for_prompt(prompt: str, provider: str, model: str) -> list[str]:
    return [
        "hermes",
        "chat",
        "-q",
        prompt,
        "-Q",
        "--provider",
        provider,
        "-m",
        model,
        "--max-turns",
        "1",
        "--source",
        "tool",
    ]


def _run_case(case: dict[str, Any], *, provider: str, model: str) -> dict[str, Any]:
    prompt = _prompt_for_case(case)
    command = _command_for_prompt(prompt, provider, model)
    result = subprocess.run(
        command,
        cwd=WORKSPACE_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()
    if result.returncode != 0:
        raise RuntimeError(
            f"Live model call failed for {case['case_id']} with exit code {result.returncode}: {stderr or stdout}"
        )
    payload = json.loads(_extract_last_valid_json_block(stdout))
    return {
        "case_id": case["case_id"],
        "focus": case["focus"],
        "evidence_packet": case["evidence_packet"],
        "prompt": prompt,
        "command": command,
        "raw_stdout": stdout,
        "raw_stderr": stderr,
        "response": payload,
    }


def _aggregate(case_outputs: list[dict[str, Any]]) -> dict[str, Any]:
    claim_counts = Counter(item["response"]["claim_label"] for item in case_outputs)
    gap_counts = Counter(item["response"]["primary_gap"] for item in case_outputs)
    target_section_counts = Counter(item["response"]["target_section"] for item in case_outputs)
    tighten_limitations_count = sum(
        1 for item in case_outputs if bool(item["response"].get("tighten_limitations"))
    )
    return {
        "case_count": len(case_outputs),
        "claim_counts": dict(claim_counts),
        "primary_gap_counts": dict(gap_counts),
        "target_section_counts": dict(target_section_counts),
        "tighten_limitations_count": tighten_limitations_count,
        "mean_confidence": round(
            sum(float(item["response"].get("confidence", 0.0)) for item in case_outputs)
            / len(case_outputs),
            6,
        )
        if case_outputs
        else 0.0,
    }


def _rerun_command(output_dir: Path, provider: str, model: str) -> str:
    script_path = Path(__file__).resolve().relative_to(WORKSPACE_ROOT)
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        return (
            f"source {shlex.quote(venv + '/bin/activate')} && "
            + " ".join(
                shlex.quote(part)
                for part in [
                    "python",
                    str(script_path),
                    "--provider",
                    provider,
                    "--model",
                    model,
                    "--output-dir",
                    str(output_dir.relative_to(WORKSPACE_ROOT)),
                ]
            )
        )
    return " ".join(
        shlex.quote(part)
        for part in [
            sys.executable,
            str(script_path),
            "--provider",
            provider,
            "--model",
            model,
            "--output-dir",
            str(output_dir.relative_to(WORKSPACE_ROOT)),
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a bounded live LLM claim-boundary probe for the P2P-ICN lane."
    )
    parser.add_argument("--provider", default=DEFAULT_PROVIDER)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument(
        "--timestamp",
        help="UTC timestamp slug (default: current UTC in YYYYMMDDTHHMMSSZ form).",
    )
    parser.add_argument("--output-dir", help="Optional explicit artifact directory.")
    args = parser.parse_args()

    timestamp = args.timestamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_dir = (
        Path(args.output_dir)
        if args.output_dir
        else (LANE_ROOT / "artifacts" / "live_llm" / timestamp)
    )
    prompts_dir = output_dir / "prompts"
    raw_dir = output_dir / "raw"
    prompts_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    cases = _build_cases()
    baseline_commit = _git_baseline()
    utc_now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    case_outputs: list[dict[str, Any]] = []

    for index, case in enumerate(cases, start=1):
        case_output = _run_case(case, provider=args.provider, model=args.model)
        case_outputs.append(case_output)
        stem = f"{index:02d}-{_slugify(case['case_id'])}"
        (prompts_dir / f"{stem}.txt").write_text(case_output["prompt"], encoding="utf-8")
        (raw_dir / f"{stem}.txt").write_text(
            case_output["raw_stdout"]
            + ("\n" if not case_output["raw_stdout"].endswith("\n") else ""),
            encoding="utf-8",
        )

    aggregate = _aggregate(case_outputs)
    metadata = {
        "utc_timestamp": utc_now,
        "provider": args.provider,
        "model": args.model,
        "baseline_commit": baseline_commit,
        "workspace_root": str(WORKSPACE_ROOT),
        "lane_root": str(LANE_ROOT),
        "artifact_dir": str(output_dir.relative_to(WORKSPACE_ROOT)),
        "harness_script": str(Path(__file__).resolve().relative_to(WORKSPACE_ROOT)),
        "source_inputs": {
            "manuscript": str(MANUSCRIPT_PATH.relative_to(WORKSPACE_ROOT)),
        },
        "command_template": "hermes chat -q <prompt> -Q --provider {provider} -m {model} --max-turns 1 --source tool",
    }

    renderable_outputs = []
    for index, item in enumerate(case_outputs, start=1):
        stem = f"{index:02d}-{_slugify(item['case_id'])}"
        renderable_outputs.append(
            {
                "case_id": item["case_id"],
                "focus": item["focus"],
                "evidence_packet": item["evidence_packet"],
                "command": item["command"],
                "response": item["response"],
                "raw_stdout_path": str((raw_dir / f"{stem}.txt").relative_to(output_dir)),
                "prompt_path": str((prompts_dir / f"{stem}.txt").relative_to(output_dir)),
            }
        )

    summary_lines = [
        f"# Live LLM claim-boundary probe ({utc_now})",
        "",
        f"- provider: `{args.provider}`",
        f"- model: `{args.model}`",
        f"- baseline commit: `{baseline_commit}`",
        f"- cases probed: `{aggregate['case_count']}`",
        f"- claim counts: `{json.dumps(aggregate['claim_counts'], sort_keys=True)}`",
        f"- primary gap counts: `{json.dumps(aggregate['primary_gap_counts'], sort_keys=True)}`",
        f"- target section counts: `{json.dumps(aggregate['target_section_counts'], sort_keys=True)}`",
        f"- tighten limitations: `{aggregate['tighten_limitations_count']}` / `{aggregate['case_count']}`",
        f"- mean confidence: `{aggregate['mean_confidence']}`",
        "",
        "## Case outputs",
    ]
    for item in renderable_outputs:
        response = item["response"]
        summary_lines.append(
            "- `"
            + item["case_id"]
            + "`: `"
            + response["claim_label"]
            + "` | primary_gap=`"
            + response["primary_gap"]
            + "` | target_section=`"
            + response["target_section"]
            + "` | tighten_limitations=`"
            + str(response["tighten_limitations"])
            + "` | confidence=`"
            + str(response["confidence"])
            + "` | recommended_edit="
            + response["recommended_edit"]
            + " | rationale="
            + response["rationale"]
        )
    summary_lines.append("")
    summary_lines.append(
        "This packet is a bounded live reviewer-simulation audit of manuscript claim framing, not a substitute for new network experiments."
    )

    (output_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "inputs.json").write_text(
        json.dumps(cases, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "outputs.json").write_text(
        json.dumps(renderable_outputs, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "aggregate_metrics.json").write_text(
        json.dumps(aggregate, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "command.txt").write_text(
        _rerun_command(output_dir, args.provider, args.model) + "\n",
        encoding="utf-8",
    )
    (output_dir / "README.md").write_text(
        "\n".join(summary_lines) + "\n", encoding="utf-8"
    )

    print(
        json.dumps(
            {
                "artifact_dir": str(output_dir.relative_to(WORKSPACE_ROOT)),
                "provider": args.provider,
                "model": args.model,
                "baseline_commit": baseline_commit,
                "aggregate": aggregate,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

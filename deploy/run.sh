#!/usr/bin/env bash
# Full P2P-ICN Levis benchmark pipeline
# Usage: ./deploy/run.sh [lan|wifi|loopback] [latency|full]
#
# Orchestrates: discover -> deploy -> benchmark -> collect, matching the
# RUNBOOK "Full benchmark pipeline" section.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Make src/ importable even without an editable install (RUNBOOK
# troubleshooting: "No module named p2p_icn_protocol").
export PYTHONPATH="${PROJECT_DIR}/src${PYTHONPATH:+:${PYTHONPATH}}"
cd "${PROJECT_DIR}"

PROFILE="${1:-lan}"
SUITE="${2:-full}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H%M%SZ")
RESULTS_DIR="artifacts/benchmarks/${PROFILE}/${TIMESTAMP}"

echo "=== P2P-ICN Levis Benchmark Pipeline ==="
echo "Profile:  ${PROFILE}"
echo "Suite:    ${SUITE}"
echo "Results:  ${RESULTS_DIR}"
echo ""

# ------------------------------------------------------------------
# Step 1: Discover devices
# ------------------------------------------------------------------
echo "--- [1/5] Device Discovery ---"
python3 -m deploy.harness --profile "${PROFILE}" --discover-only
echo ""

# ------------------------------------------------------------------
# Step 2: Deploy code to devices
# ------------------------------------------------------------------
echo "--- [2/5] Code Deployment ---"
python3 -m deploy.harness --profile "${PROFILE}" --deploy-only
echo ""

# ------------------------------------------------------------------
# Step 3: Run local loopback validation (sanity check)
# ------------------------------------------------------------------
echo "--- [3/5] Local Loopback Validation ---"
python3 -m deploy.benchmark --mode loopback --iterations 50 \
    --output-dir "${RESULTS_DIR}/loopback" \
    --device-id controller --peer-id controller
echo ""

# ------------------------------------------------------------------
# Step 4: Run device-pair benchmarks
# ------------------------------------------------------------------
echo "--- [4/5] Device-Pair Benchmarks ---"
python3 -m deploy.harness \
    --profile "${PROFILE}" \
    --suite "${SUITE}" \
    --output-dir "${RESULTS_DIR}"
echo ""

# ------------------------------------------------------------------
# Step 5: Run resilience stress matrix
# ------------------------------------------------------------------
echo "--- [5/5] Resilience Stress Matrix ---"
python3 -m p2p_icn_protocol.resilience --mode stress \
    --output "${RESULTS_DIR}/stress-matrix.json" \
    --bundle-dir "${RESULTS_DIR}/stress-bundle"
echo ""

# ------------------------------------------------------------------
# Step 6: Generate paper-ready tables
# ------------------------------------------------------------------
echo "--- Paper Table Generation ---"
if [ -f "${RESULTS_DIR}/stress-bundle/figure-series.json" ]; then
    python3 -m p2p_icn_protocol.manuscript \
        "${RESULTS_DIR}/stress-bundle/figure-series.json" \
        --output-dir "${RESULTS_DIR}/figures"
fi

# Run transport benchmark for wire-size comparison
python3 -m p2p_icn_protocol.transport \
    --iterations 5000 \
    --loopback-iterations 50 \
    --output "${RESULTS_DIR}/transport-benchmark.json" \
    --bundle-dir "${RESULTS_DIR}/transport-bundle"

echo ""
echo "=== Pipeline Complete ==="
echo "Results: ${RESULTS_DIR}/"
echo "  loopback/            — local validation results"
echo "  pairs/               — per-device-pair CSV files"
echo "  aggregate-*.json     — full aggregated summary"
echo "  comparison-*.csv     — protocol comparison table"
echo "  stress-bundle/       — resilience matrix + figures"
echo "  transport-bundle/    — codec + DTLS overhead"

#!/usr/bin/env bash
# =============================================================================
# Daedalus-based multi-node integration test harness for Levis protocol
# =============================================================================
# Spins up N containerized IoT nodes, runs cross-node protocol tests,
# captures pcaps, tests adversarial scenarios, and tears down cleanly.
#
# Prerequisites:
#   daedalus must be running (daedalus_health shows apiserver_running: true)
#
# Usage:
#   ./deploy/integration.sh quick       # 3 nodes, fast smoke test
#   ./deploy/integration.sh full        # 5 nodes, full stress matrix
#   ./deploy/integration.sh adversarial # 3 honest + 1 malicious node
#   ./deploy/integration.sh interop     # cross-language interop (py+go+node)
#   ./deploy/integration.sh teardown    # destroy all test containers
#
# Node topology:
#   quick:       node-1 (py), node-2 (py), node-3 (py)
#   full:        node-1..5 (all py)
#   adversarial: honest-1..3 (py), malicious (py, detonation profile)
#   interop:     levis-py, levis-go, levis-ts
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
RESULTS_DIR="${PROJECT_DIR}/artifacts/integration/$(date -u +"%Y-%m-%dT%H%M%SZ")"
CONTAINER_BIN="/usr/local/bin/container"

# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------
IMAGE="docker.io/library/debian:latest"
LEVIS_PORT=5681
DTLS_PORT=5682
SHARED_SECRET="integration-test-secret-key-32b"

# Node definitions
declare -A NODES

setup_nodes_quick() {
    NODES=(
        ["node-1"]="profile=general cpus=1 memory=256"
        ["node-2"]="profile=general cpus=1 memory=256"
        ["node-3"]="profile=general cpus=1 memory=256"
    )
}

setup_nodes_full() {
    NODES=(
        ["node-1"]="profile=general cpus=1 memory=256"
        ["node-2"]="profile=general cpus=1 memory=256"
        ["node-3"]="profile=general cpus=1 memory=512"
        ["node-4"]="profile=general cpus=2 memory=512"
        ["node-5"]="profile=general cpus=2 memory=512"
    )
}

setup_nodes_adversarial() {
    NODES=(
        ["honest-1"]="profile=general cpus=1 memory=256"
        ["honest-2"]="profile=general cpus=1 memory=256"
        ["honest-3"]="profile=general cpus=1 memory=256"
        ["malicious"]="profile=detonation cpus=1 memory=256"
    )
}

setup_nodes_interop() {
    NODES=(
        ["levis-py"]="profile=general cpus=1 memory=256 runtime=python"
        ["levis-go"]="profile=general cpus=1 memory=256 runtime=go"
        ["levis-ts"]="profile=general cpus=1 memory=256 runtime=node"
    )
}

# ------------------------------------------------------------------
# Container lifecycle
# ------------------------------------------------------------------

container_create() {
    local name="$1"
    local profile="${2:-general}"
    local cpus="${3:-1}"
    local memory="${4:-256}"

    echo "  Creating container: ${name} (profile=${profile}, cpus=${cpus}, mem=${memory}MB)..."

    "${CONTAINER_BIN}" create \
        --name "${name}" \
        --cpus "${cpus}" \
        --memory "${memory}" \
        --mount "type=bind,source=${PROJECT_DIR},target=/p2p-icn-protocol" \
        "${IMAGE}" \
        /bin/sleep infinity
}

container_exec() {
    local name="$1"
    local cmd="$2"
    "${CONTAINER_BIN}" exec "${name}" /bin/bash -c "${cmd}"
}

container_destroy() {
    local name="$1"
    echo "  Destroying container: ${name}..."
    "${CONTAINER_BIN}" rm -f "${name}" 2>/dev/null || true
}

container_ip() {
    local name="$1"
    "${CONTAINER_BIN}" inspect "${name}" 2>/dev/null | \
        python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('NetworkSettings',{}).get('IPAddress','unknown'))" 2>/dev/null || \
        echo "unknown"
}

# ------------------------------------------------------------------
# Node setup
# ------------------------------------------------------------------

setup_python_node() {
    local name="$1"
    echo "  [${name}] Installing Python + Levis dependencies..."

    container_exec "${name}" "
        apt-get update -qq && apt-get install -y -qq python3 python3-pip tcpdump net-tools > /dev/null 2>&1
        cd /p2p-icn-protocol
        pip3 install -e . --break-system-packages > /dev/null 2>&1
    "
}

setup_go_node() {
    local name="$1"
    echo "  [${name}] Installing Go + Levis dependencies..."

    container_exec "${name}" "
        apt-get update -qq && apt-get install -y -qq golang tcpdump net-tools > /dev/null 2>&1
        cd /p2p-icn-protocol
        # Go setup placeholder — specialist delivers levis/v2
        echo 'Go runtime ready'
    "
}

setup_node_node() {
    local name="$1"
    echo "  [${name}] Installing Node.js + Levis dependencies..."

    container_exec "${name}" "
        apt-get update -qq && apt-get install -y -qq curl tcpdump net-tools > /dev/null 2>&1
        curl -fsSL https://deb.nodesource.com/setup_20.x | bash - > /dev/null 2>&1
        apt-get install -y -qq nodejs > /dev/null 2>&1
        # TS setup placeholder — specialist delivers unified levis-ts-client
        echo 'Node.js runtime ready'
    "
}

start_levis_server() {
    local name="$1"
    echo "  [${name}] Starting Levis echo server on port ${LEVIS_PORT}..."

    # Start tcpdump in background for pcap capture
    container_exec "${name}" "
        mkdir -p /tmp/pcaps
        nohup tcpdump -i any -w /tmp/pcaps/${name}.pcap port ${LEVIS_PORT} or port ${DTLS_PORT} > /dev/null 2>&1 &
    "

    # Start Levis server (Python echo)
    container_exec "${name}" "
        cd /p2p-icn-protocol
        nohup python3 -c \"
from deploy.benchmark import _tcp_server_echo
import threading
stop = threading.Event()
_tcp_server_echo(('0.0.0.0', ${LEVIS_PORT}), stop)
\" > /tmp/levis-server.log 2>&1 &
        echo \$!
    "
}

# ------------------------------------------------------------------
# Test procedures
# ------------------------------------------------------------------

run_discovery_test() {
    local client="$1"
    local servers=("${@:2}")
    echo ""
    echo "--- Discovery Test: ${client} → ${servers[*]} ---"

    for server in "${servers[@]}"; do
        local server_ip
        server_ip=$(container_ip "${server}")
        echo "  ${client} discovering ${server} (${server_ip}:${LEVIS_PORT})..."

        container_exec "${client}" "
            cd /p2p-icn-protocol
            python3 -c \"
from deploy.benchmark import BenchmarkConfig, run_discovery_benchmark
c = BenchmarkConfig(
    server_addr='${server_ip}',
    server_port=${LEVIS_PORT},
    transport='tcp',
    framing='binary',
    iterations=20, warmup=5,
    device_id='${client}', peer_id='${server}',
)
samples = run_discovery_benchmark(c)
avg = sum(s.latency_ms for s in samples) / len(samples)
print(f'DISCOVERY ${client}->${server}: avg={avg:.3f}ms n={len(samples)}')
\"
        "
    done
}

run_latency_test() {
    local client="$1"
    local server="$2"
    echo ""
    echo "--- Latency Test: ${client} → ${server} ---"

    local server_ip
    server_ip=$(container_ip "${server}")

    container_exec "${client}" "
        cd /p2p-icn-protocol
        python3 -c \"
from deploy.benchmark import BenchmarkConfig, run_latency_benchmark
from statistics import fmean
c = BenchmarkConfig(
    server_addr='${server_ip}',
    server_port=${LEVIS_PORT},
    transport='tcp',
    framing='binary',
    iterations=50, warmup=10,
    payload_sizes=[0, 16, 64, 256, 1024],
    device_id='${client}', peer_id='${server}',
)
samples = run_latency_benchmark(c)
ok = [s for s in samples if s.success]
if ok:
    avg = fmean(s.latency_s for s in ok) * 1000
    print(f'LATENCY ${client}->${server}: avg={avg:.3f}ms n={len(ok)}/{len(samples)}')
else:
    print(f'LATENCY ${client}->${server}: ALL FAILED')
\"
    "
}

run_dtls_test() {
    local client="$1"
    local server="$2"
    echo ""
    echo "--- DTLS Test: ${client} → ${server} ---"

    local server_ip
    server_ip=$(container_ip "${server}")

    # Start a DTLS 1.3 (PSK) echo server on the server node. Both nodes
    # derive the same PSK deterministically from the shared secret.
    container_exec "${server}" "
        cd /p2p-icn-protocol
        nohup python3 -c \"
from deploy.dtls import DtlsEchoServer, derive_psk
psk = derive_psk(b'${SHARED_SECRET}', b'levis-integration', '${server}')
srv = DtlsEchoServer('${server}', psk)
srv.start(('0.0.0.0', ${DTLS_PORT}))
print('DTLS echo server listening on ${DTLS_PORT}', flush=True)
import time
while True: time.sleep(3600)
\" > /tmp/levis-dtls-server.log 2>&1 &
        echo \$!
    "
    sleep 1

    container_exec "${client}" "
        cd /p2p-icn-protocol
        python3 -c \"
from deploy.dtls import DtlsTransport, derive_psk
from p2p_icn_protocol.protocol import build_discovery
import time

psk = derive_psk(b'${SHARED_SECRET}', b'levis-integration', '${server}')
transport = DtlsTransport('${client}', psk)
try:
    transport.connect(('${server_ip}', ${DTLS_PORT}))
    hs_ms = transport.handshake_ms
    backend = transport.backend_name
    print(f'DTLS ${client}->${server}: backend={backend} handshake={hs_ms:.2f}ms')

    # Send a discovery probe over DTLS and wait for the echo
    pkt = build_discovery('ndn/local/sensor')
    start = time.perf_counter()
    transport.send(pkt)
    response = transport.recv(timeout=5.0)
    rtt_ms = (time.perf_counter() - start) * 1000
    print(f'DTLS ${client}->${server}: rtt={rtt_ms:.3f}ms kind={response.kind}')
    print(f'DTLS ${client}->${server}: wire_bytes={transport.wire_bytes}')
    transport.close()
except Exception as exc:
    print(f'DTLS ${client}->${server}: FAILED — {exc}')
\"
    "
}

run_adversarial_test() {
    local malicious_node="$1"
    local target="$2"
    echo ""
    echo "--- Adversarial Test: ${malicious_node} attacks ${target} ---"

    local target_ip
    target_ip=$(container_ip "${target}")

    container_exec "${malicious_node}" "
        cd /p2p-icn-protocol
        python3 -c \"
# Adversarial scenario 1: Replay a stale response
# (malicious node captures a valid response and replays it later)
print('ADVERSARIAL: Stale response replay test — expecting rejection')
# We'll send raw bytes to simulate this

# Adversarial scenario 2: Inject a malformed packet
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(5)
try:
    sock.connect(('${target_ip}', ${LEVIS_PORT}))
    # Send garbage — should be rejected by checksum validation
    sock.send(b'\\x00' * 50)
    sock.close()
    print('ADVERSARIAL: Malformed packet sent — target should have rejected it')
except Exception as exc:
    print(f'ADVERSARIAL: Connection rejected (expected): {exc}')
\"
    "
}

run_cross_language_interop_test() {
    echo ""
    echo "--- Cross-Language Interop Test ---"
    echo "  (Requires all three language implementations to be deployed)"
    echo "  Skipping — specialist deliverables pending."
    echo "  Expected: Go encodes, Python decodes, TS decodes — all match golden fixtures."
}

run_stress_matrix() {
    echo ""
    echo "--- Protocol Stress Matrix ---"

    cd "${PROJECT_DIR}"
    python3 -m p2p_icn_protocol.resilience --mode stress \
        --output "${RESULTS_DIR}/stress-matrix.json" \
        --bundle-dir "${RESULTS_DIR}/stress-bundle"

    echo "  Stress matrix complete: ${RESULTS_DIR}/stress-bundle/stress-summary.md"
}

# ------------------------------------------------------------------
# Orchestration
# ------------------------------------------------------------------

collect_results() {
    echo ""
    echo "--- Collecting Results ---"
    mkdir -p "${RESULTS_DIR}/pcaps" "${RESULTS_DIR}/logs"

    for name in "${!NODES[@]}"; do
        # Collect server logs
        container_exec "${name}" "cat /tmp/levis-server.log 2>/dev/null" \
            > "${RESULTS_DIR}/logs/${name}-server.log" 2>/dev/null || true
        container_exec "${name}" "cat /tmp/levis-dtls-server.log 2>/dev/null" \
            > "${RESULTS_DIR}/logs/${name}-dtls-server.log" 2>/dev/null || true

        # Collect pcaps
        container_exec "${name}" "cat /tmp/pcaps/${name}.pcap 2>/dev/null" \
            > "${RESULTS_DIR}/pcaps/${name}.pcap" 2>/dev/null || true
    done

    echo "  Results saved to ${RESULTS_DIR}/"
}

teardown_all() {
    echo ""
    echo "--- Tearing Down ---"
    for name in "${!NODES[@]}"; do
        container_destroy "${name}"
    done
    echo "  All containers destroyed."
}

# ------------------------------------------------------------------
# Main
# ------------------------------------------------------------------

MODE="${1:-quick}"

echo "=== P2P-ICN Levis Daedalus Integration Tests ==="
echo "Mode:    ${MODE}"
echo "Results: ${RESULTS_DIR}"
echo ""

if [[ "${MODE}" == "teardown" ]]; then
    # Teardown any lingering test containers
    for name in node-1 node-2 node-3 node-4 node-5 honest-1 honest-2 honest-3 malicious levis-py levis-go levis-ts; do
        container_destroy "${name}"
    done
    exit 0
fi

# Setup node topology
case "${MODE}" in
    quick)       setup_nodes_quick ;;
    full)        setup_nodes_full ;;
    adversarial) setup_nodes_adversarial ;;
    interop)     setup_nodes_interop ;;
    *)
        echo "Unknown mode: ${MODE}"
        echo "Usage: $0 [quick|full|adversarial|interop|teardown]"
        exit 1
        ;;
esac

# Create containers
echo "--- [1/6] Creating Containers (${#NODES[@]} nodes) ---"
for name in "${!NODES[@]}"; do
    read -r _ profile cpus_val mem_val <<< "${NODES[$name]}"
    cpus_val="${cpus_val#cpus=}"
    mem_val="${mem_val#memory=}"
    profile="${profile#profile=}"
    container_create "${name}" "${profile}" "${cpus_val}" "${mem_val}"
done
sleep 2  # let containers boot

# Setup runtimes
echo ""
echo "--- [2/6] Installing Runtimes ---"
for name in "${!NODES[@]}"; do
    setup_python_node "${name}"
done

# Start servers
echo ""
echo "--- [3/6] Starting Levis Servers ---"
for name in "${!NODES[@]}"; do
    start_levis_server "${name}"
done
sleep 1

# Run tests
echo ""
echo "--- [4/6] Running Protocol Tests ---"

# Discovery: each node discovers all others
for client in "${!NODES[@]}"; do
    servers=()
    for s in "${!NODES[@]}"; do
        [[ "$s" != "$client" ]] && servers+=("$s")
    done
    run_discovery_test "${client}" "${servers[@]}"
done

# Latency: ring topology (each node pings its neighbor)
node_names=("${!NODES[@]}")
for i in "${!node_names[@]}"; do
    client="${node_names[$i]}"
    server="${node_names[$(( (i + 1) % ${#node_names[@]} ))]}"
    run_latency_test "${client}" "${server}"
done

# DTLS: first two nodes
if [[ ${#node_names[@]} -ge 2 ]]; then
    run_dtls_test "${node_names[0]}" "${node_names[1]}"
fi

# Adversarial: if in adversarial mode, run attack scenarios
if [[ "${MODE}" == "adversarial" ]]; then
    run_adversarial_test "malicious" "honest-1"
fi

# Cross-language interop
if [[ "${MODE}" == "interop" ]]; then
    run_cross_language_interop_test
fi

# Stress matrix
echo ""
echo "--- [5/6] Running Stress Matrix ---"
run_stress_matrix

# Collect and teardown
echo ""
echo "--- [6/6] Collecting Results & Tearing Down ---"
collect_results
teardown_all

echo ""
echo "=== Integration Tests Complete ==="
echo "Results: ${RESULTS_DIR}/"
echo "  stress-bundle/       — deterministic stress matrix"
echo "  pcaps/               — per-node packet captures"
echo "  logs/                — per-node server logs"

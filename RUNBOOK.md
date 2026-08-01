# P2P-ICN Levis Protocol — Project Runbook

## Overview

This document covers the complete workflow from zero to published results for the
converged P2P-ICN Levis protocol. The project unifies three codebases (Go, Python,
TypeScript) around a single wire-format specification and provides deployment
automation, security hardening, resource profiling, and containerized integration
testing.

## Repository Map

```
p2p-icn-protocol/          # Python — research orchestration & paper
├── src/p2p_icn_protocol/  # Core protocol (Packet, FlowState, Auth)
├── deploy/                # Deployment & benchmark automation
│   ├── benchmark.py       # Client-side benchmark runner
│   ├── dtls.py            # DTLS 1.3 transport security layer
│   ├── profiler.py        # Constrained-device resource profiler
│   ├── harness.py         # Multi-device SSH orchestration
│   ├── integration.sh     # Daedalus container-based integration tests
│   ├── run.sh             # Full benchmark pipeline script
│   ├── devices.yaml       # Device inventory & pairings
│   └── profiles/          # LAN/WiFi benchmark configs
├── paper/                 # LaTeX manuscript
│   ├── P2P-ICN.tex        # Main paper
│   └── revision-sections.tex  # Updated sections for converged protocol
├── tests/                 # Protocol unit tests
└── artifacts/             # Benchmark outputs (gitignored)

../levis-ts-client/        # TypeScript — browser & Node.js
../levis-go/               # Go — embedded Linux targets (v1 legacy, v2 new)
```

## Quick Start (Local Validation)

```bash
# 1. Install dependencies
cd p2p-icn-protocol
uv sync --group dev

# 2. Run protocol unit tests
uv run pytest -q

# 3. Run stress matrix (deterministic resilience validation)
uv run p2p-icn-resilience --mode stress \
    --output artifacts/latest-stress-matrix.json \
    --bundle-dir artifacts/latest-stress-bundle

# 4. Run local loopback benchmark (validates harness)
python3 -m deploy.benchmark --mode loopback --iterations 100
```

## Development Workflow

### When the specialist delivers changes

**Python (`p2p-icn-protocol/src/`):**
```bash
# Reinstall after changes
uv pip install -e .
# Verify API
python3 -c "
from p2p_icn_protocol.protocol import Packet, FlowState, AuthenticatedChannel
p = build_discovery('test')
assert len(p.encode_levis()) >= 39
print('Python API OK')
"
# Run tests
uv run pytest -q
```

**TypeScript (`../levis-ts-client/`):**
```bash
cd ../levis-ts-client
npm install
npm run build
npm test
```

**Go (`../levis-go/`):**
```bash
cd ../levis-go
cd v2
go test ./...
```

### Cross-language interop validation

Once all three implementations share the wire format, verify with golden fixtures:

```bash
# 1. Generate golden fixtures from Python
python3 -c "
from p2p_icn_protocol.protocol import build_discovery, build_request, build_response, build_ack, fixture_flow_id
p = build_discovery('ndn/local/sensor')
open('fixtures/packet-discovery.bin', 'wb').write(p.encode_levis())
# ... repeat for all packet types
"

# 2. Verify TypeScript decodes them
cd ../levis-ts-client
npx ts-node -e "
import { decodePacket } from './src/codec.js';
import { readFileSync } from 'fs';
const wire = new Uint8Array(readFileSync('../p2p-icn-protocol/fixtures/packet-discovery.bin'));
const pkt = decodePacket(wire);
console.log('TS decode OK:', pkt.msgType);
"

# 3. Verify Go decodes them
cd ../levis-go/v2
go run ./cmd/levis-verify ../p2p-icn-protocol/fixtures/
```

## Daedalus Integration Testing (No Hardware Required)

Prerequisite: daedalus must be running (`daedalus_health` returns `apiserver_running: true`).

```bash
# Quick smoke test — 3 simulated IoT nodes on shared virtual network
./deploy/integration.sh quick

# Full stress matrix — 5 nodes with constrained resource limits
./deploy/integration.sh full

# Security testing — 3 honest + 1 malicious node in detonation sandbox
./deploy/integration.sh adversarial

# Cross-language interop — Python + Go + Node containers
./deploy/integration.sh interop

# Teardown
./deploy/integration.sh teardown
```

Each mode:
- Creates containers with `--cpus` and `--memory` limits matching IoT device classes
- Installs runtimes and mounts the project code
- Starts Levis echo servers on all nodes
- Runs discovery, latency, and DTLS tests between all pairs
- Captures pcaps on every node
- Runs the deterministic stress matrix
- Tears down and collects all artifacts to `artifacts/integration/<timestamp>/`

## Physical Device Deployment

### Prerequisites
- 8 devices configured in `deploy/devices.yaml`
- SSH key-based access (no password prompts)
- All devices on the same LAN segment or WiFi network
- Python 3.10+ on all devices

### Full benchmark pipeline

```bash
# LAN benchmark (wired Ethernet)
./deploy/run.sh lan full

# WiFi benchmark
./deploy/run.sh wifi full

# Loopback only (local validation, no devices needed)
./deploy/run.sh loopback full
```

### Manual step-by-step

```bash
# 1. Discover which devices are reachable
python3 -m deploy.harness --profile lan --discover-only

# 2. Deploy code to all reachable devices
python3 -m deploy.harness --profile lan --deploy-only

# 3. Run latency benchmark on all device pairs
python3 -m deploy.harness --profile lan --suite latency

# 4. Run a single pair for debugging
python3 -m deploy.benchmark --mode lan --server pi-1:5681 \
    --transport tcp --iterations 50 --device-id pi-2 --peer-id pi-1
```

### Resource profiling on a device

```bash
# SSH to the device, start the Levis server, then on the controller:
python3 -m deploy.profiler --pid $(ssh pi-1 "pgrep -f levis") \
    --device pi-1 --duration 60 --output artifacts/profiles/pi-1.json
```

## Paper Generation

### Results ingestion

After benchmarks complete, results land in `artifacts/benchmarks/<profile>/<timestamp>/`:

```
aggregate-*.json      → import into paper comparison table
pairs/*.csv           → per-device-pair latency data
stress-bundle/        → stress matrix figures + markdown summary
transport-bundle/     → codec + DTLS overhead figures
profiles/*.json       → constrained-device resource data
pcaps/*.pcap          → raw packet captures
```

### Updating the paper

The paper's `revision-sections.tex` contains result templates with `[AUTO-GENERATED]`
placeholders. After benchmarks complete:

1. Run the aggregation and open the JSON:
   ```bash
   cat artifacts/benchmarks/lan/*/aggregate-*.json | python3 -m json.tool
   ```

2. Fill in the LaTeX tables in `revision-sections.tex`

3. Compile:
   ```bash
   cd paper
   pdflatex P2P-ICN.tex && pdflatex P2P-ICN.tex
   ```

4. Audit for overfull/underfull boxes:
   ```bash
   grep -E 'Overfull|Underfull|Warning' P2P-ICN.log
   ```

## Key Design Decisions

| Decision | Rationale |
|---|---|
| Blake2b-224 for content hashing | 28 bytes fits in one cache line; faster than SHA-256 on ARM |
| Internet checksum (RFC 1071) for header integrity | < 50 ns on Cortex-A53 vs ~1.2 µs for SHA-256 |
| DTLS 1.3 PSK mode for IoT | 1-RTT handshake, 0-RTT resumption, ChaCha20 for ARM without AES-NI |
| Bounded flow cache (8 entries) | Survives 2 consecutive losses (most common WiFi burst pattern) |
| Single binary wire format | Removes JSON overhead; cross-language interop guaranteed by spec |
| Separable layers (wire → flow → auth → transport) | Each layer testable in isolation; swap auth without touching flow |

## Troubleshooting

### "No module named p2p_icn_protocol"
```bash
uv pip install -e .   # editable install from project root
```

### "Packet object has no attribute encode_levis"
The specialist has updated the wire format. Run `uv pip install -e .` to pick up changes.

### Daedalus container fails to start
```bash
# Check daedalus health
python3 -c "from mcp__cartograph__cartograph_call import ... "  # or check daedalus_health

# Verify container binary
/usr/local/bin/container --version
```

### SSH connection refused during deployment
```bash
# Check device reachability
python3 -m deploy.harness --profile lan --discover-only

# Verify SSH key
ssh -o BatchMode=yes pi@raspberrypi-1.local echo ok
```

### Benchmark produces no results
- Verify the echo server started: check `/tmp/levis-server.log` on the server device
- Check the port is open: `nc -zv <server> 5681`
- Run with `--iterations 1 --warmup 0` for quick debugging

## Next Milestones

1. **Specialist completes TS + Go unification** → cross-language interop tests via daedalus
2. **Live LAN/WiFi benchmarks** → populate paper results tables
3. **Constrained-device profiles** → Pi + Jetson RAM/CPU/power data
4. **DTLS integration testing** → handshake latency + session resumption benchmarks
5. **Paper submission** → compile final PDF with all results

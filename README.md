# P2P-ICN Levis Protocol

Converged P2P ICN/NDN-style protocol implementation in Python, TypeScript, and Go — sharing a single canonical wire format, flow management, auth layer, and test scenarios.

## Wire Format (Levis)

39-byte fixed header: `28 (Blake2b-224 hash) + 1 (msgType) + 4 (seqNum) + 4 (seqLen) + 2 (checksum)` + optional JSON payload.

Content names are **never** sent on the wire — only their 28-byte Blake2b-224 hashes appear in packet headers.

## Implemented

- **Levis wire format** — `encode_levis()` / `decode_levis()` with RFC 1071 internet checksum
- **5 message types** — DiscoveryRequest (0), DiscoveryResponse (1), Request (2), Response (3), Acknowledgment (4)
- **FlowState** — 18-rule state machine with timeout tracking, retry budget, completed-flow replay cache
- **AuthenticatedChannel** — HMAC-SHA256 envelope with nonce replay protection (sliding window)
- **Fragmentation** — MTU-aware split/reassemble matching the TS implementation
- **UDP multicast transport** — `UdpTransport` for discovery and broadcast
- **TCP unicast transport** — `TcpTransport` / `TcpServer` with length-prefixed framing
- **Stress matrix** — 14+ deterministic scenarios with JSON output matching cross-language schema
- **Transport benchmark** — Codec microbenchmark + localhost TCP loopback
- **SVG figure generation** — Dependency-free manuscript figures from benchmark JSON
- **Golden fixtures** — Binary `.bin` files for cross-language interop verification
- **63 pytest tests** — Full coverage of packet, flow, auth, fragmentation, resilience, and transport

## Layout

```
src/p2p_icn_protocol/
├── __init__.py          # Public API
├── protocol.py          # Packet + FlowState + AuthenticatedChannel
├── hash.py              # Blake2b-224 + Internet checksum
├── fragmentation.py     # MTU-aware split/reassemble
├── builder.py           # Packet factory functions
├── resilience.py        # Stress matrix runner
├── transport.py         # Codec + loopback benchmarks
├── manuscript.py        # SVG figure generation
├── demo.py              # Minimal happy-path exchange
├── udp_transport.py     # UDP multicast transport
├── tcp_transport.py     # TCP client + server
tests/
├── test_protocol.py     # 63 tests
fixtures/
├── packet-*.bin         # Golden wire-format fixtures
├── envelope-auth.bin    # Auth envelope fixture
├── README.md
deploy/
├── benchmark.py         # Client-side benchmark runner
├── dtls.py              # DTLS 1.3 transport security
├── profiler.py          # Resource profiler
├── harness.py           # Multi-device SSH orchestration
├── devices.yaml         # Device inventory
├── integration.sh       # Container-based integration tests
├── run.sh               # Full benchmark pipeline
└── profiles/            # LAN/WiFi benchmark configs
```

## Quick Start

```bash
uv sync --group dev
uv run pytest -q                                    # 63 tests
uv run p2p-icn-demo                                 # Happy-path exchange
uv run p2p-icn-resilience --mode stress             # Stress matrix
uv run p2p-icn-resilience --mode stress \
    --bundle-dir artifacts/latest-stress-bundle     # Manuscript bundle
uv run p2p-icn-transport-benchmark \
    --iterations 5000 --loopback-iterations 50      # Benchmark
```

## Cross-Language Interop

```bash
# Python generates binary fixtures
python3 -c "
from p2p_icn_protocol import build_discovery
open('fixtures/packet-discovery.bin', 'wb').write(build_discovery('test').encode_levis())
"

# TypeScript decodes them
cd ../levis-ts-client
npm run build && npm test

# Go decodes them
cd ../levis-go/v2
go test ./...
```

## Flow Identity

```python
from p2p_icn_protocol import build_request, build_response, build_ack, FlowState

flow = FlowState()
req = build_request("ndn/local/sensor", seq=7, interest="telemetry/latest")
flow_id = req.payload["flow_id"]
flow.observe(req, tick=1)
flow.observe(build_response("ndn/local/sensor", seq=7, data="24.1", flow_id=flow_id), tick=2)
flow.observe(build_ack("ndn/local/sensor", seq=7, flow_id=flow_id), tick=3)
assert flow.completed
```

## Design Decisions

| Decision | Rationale |
|---|---|
| Blake2b-224 for content hashing | 28 bytes fits one cache line; faster than SHA-256 on ARM |
| Internet checksum (RFC 1071) | < 50 ns vs ~1.2 µs for SHA-256 header integrity |
| Bounded flow cache (8 entries) | Survives 2 consecutive losses (common WiFi burst pattern) |
| Single binary wire format | Cross-language interop guaranteed by frozen spec |
| Separable layers | Wire → flow → auth → transport; each testable in isolation |

## Sister Repositories

| Language | Repository | Description |
|----------|-----------|-------------|
| **TypeScript** | [`jayluxferro/levis-ts-client`](https://github.com/jayluxferro/levis-ts-client) | Browser & Node.js client library |
| **Go** | [`jayluxferro/levis`](https://github.com/jayluxferro/levis) | Embedded Linux targets (Raspberry Pi, Jetson, Tegra) |

All three share the same wire format, FlowState semantics, and pass the same stress matrix scenarios.

## Next Milestones

- Live LAN/WiFi benchmarks → populate paper results tables
- Constrained-device profiles → Pi/Jetson RAM/CPU/power data
- DTLS integration → handshake + session resumption benchmarks
- Paper revision → address reviewer comments, submit final PDF

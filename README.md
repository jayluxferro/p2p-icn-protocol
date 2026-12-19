# P2P-ICN Levis Protocol

Converged P2P ICN/NDN-style protocol implementation in Python, TypeScript, and Go — sharing a single canonical wire format, flow management, auth layer, and test scenarios.

## Wire Format (Levis)

39-byte fixed header: `28 (Blake2b-224 hash) + 1 (msgType) + 4 (seqNum) + 4 (seqLen) + 2 (checksum)` + optional JSON payload.

Content names are **never** sent on the wire — only their 28-byte Blake2b-224 hashes appear in packet headers.

## Implemented

- **Levis wire format** — `encode_levis()` / `decode_levis()` with RFC 1071 internet checksum
- **5 message types** — DiscoveryRequest (0), DiscoveryResponse (1), Request (2), Response (3), Acknowledgment (4)
- **FlowState** — 18-rule state machine with timeout tracking, retry budget, completed-flow replay cache
- **AuthenticatedChannel & BinarySecureChannel** — Reference HMAC-SHA256 JSON envelope + production +33 B ChaCha20-Poly1305 AEAD envelope with 64-bit RFC 6479 sliding-window anti-replay across Python, TypeScript, and Go
- **PoolGateway (`FIBTable` + `ContentStore`)** — Bounded LRU FIB with TTL/lowest-RTT selection and LRU Content Store caching for multi-hop forwarding
- **Fragmentation** — MTU-aware split/reassemble matching the TS implementation
- **UDP multicast transport** — `UdpTransport` for discovery and broadcast
- **TCP unicast transport** — `TcpTransport` / `TcpServer` with length-prefixed framing
- **Stress matrix** — 8 deterministic scenarios (4 loss budgets + 4 fault/poisoning rejections) with bit-identical JSON output across Python, TypeScript, and Go
- **Transport & protocol benchmarks** — Local codec/loopback benchmarks, 3-VM cross-language interop (`artifacts/container-eval-2026-12-18.json`), head-to-head Levis vs. CoAP (RFC 7252) vs. MQTT 3.1.1 (Mosquitto) baselines (`artifacts/ieee-access-baselines-2026-12-19.json`), Binary AEAD & native Pion DTLS 1.2 PSK benchmarks (`artifacts/security-eval-2026-12-19.json`), and multi-hop FIB convergence & Zipf Content Store caching (`artifacts/multihop-cs-eval-2026-12-19.json`)
- **SVG figure generation** — Dependency-free benchmark charts via `p2p_icn_protocol.manuscript`
- **Golden fixtures** — 8 binary `.bin` files (including binary AEAD) for cross-language interop verification
- **72 pytest tests** — Full coverage of packet, flow, auth, binary AEAD, fragmentation, gateway FIB/CS, resilience, and transport (197 leaf tests combined with Go `v2` and TypeScript)
- **Automated 3-language interop verifier** — `scripts/verify_interop.py` verifies all 8 golden `.bin` fixtures and 8 stress scenarios match identically across Python, TypeScript, and Go
- **Plain-English Concept Guide** — [docs/CONCEPT-GUIDE.md](docs/CONCEPT-GUIDE.md) explains Levis end to end in under 5 minutes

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
├── test_protocol.py     # 67 tests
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
uv run pytest -q                                    # 67 tests
uv run python scripts/verify_interop.py             # 3-language interop check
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
| Blake2b-224 for content hashing | 28 bytes fits one cache line; 154.93 ns in Go ARM64 |
| Internet checksum (RFC 1071) | 12.46 ns vs 57.04 ns for SHA-256 over 37 B in Go ARM64 (4.58x faster) |
| Bounded flow cache (8 entries) | Rejects completed-flow replays; default `max_retries=2` survives 2 consecutive losses |
| Single binary wire format | Cross-language interop guaranteed by frozen spec and `verify_interop.py` |
| Separable layers | Wire → flow → auth → transport; each testable in isolation |

## Sister Repositories

| Language | Repository | Description |
|----------|-----------|-------------|
| **TypeScript** | [`jayluxferro/levis-ts-client`](https://github.com/jayluxferro/levis-ts-client) | Browser & Node.js client library (49 tests) |
| **Go** | [`jayluxferro/levis`](https://github.com/jayluxferro/levis) | Embedded Linux targets (`v2`: 71 leaf tests, 6.21–8.17 MB peak RSS) |

All three share the same wire format, FlowState semantics, and pass the same 8-scenario stress matrix and 7 golden binary fixtures.

## Next Milestones (Physical Hardware Validation)

- Physical IEEE 802.11 / IEEE 802.15.4 hardware testbed (Raspberry Pi Zero 2 W / 4 aggregators + ESP32-C6 sensor nodes + inline power meter for real mJ/KB energy profiling vs. CoAP and MQTT)
- DTLS 1.3 session resumption and >100-node multi-subnet mesh churn evaluation

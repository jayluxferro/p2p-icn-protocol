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
- **Transport & protocol benchmarks** — Local codec/loopback benchmarks, 3-VM cross-language interop (`artifacts/container-eval-2026-12-18.json`), head-to-head Levis vs. CoAP (RFC 7252) vs. MQTT 3.1.1 (Mosquitto) baselines (`artifacts/ieee-access-baselines-2026-12-19.json`), Binary AEAD & native Pion DTLS 1.2 PSK benchmarks (`artifacts/security-eval-2026-12-19.json`), multi-hop FIB convergence & Zipf Content Store caching (`artifacts/multihop-cs-eval-2026-12-19.json`), and physical embedded hardware benchmarks over live 2.4 GHz IEEE 802.11n (`artifacts/physical-wifi-eval-2026-12-19.json`) and NVIDIA Jetson Nano B01 (`artifacts/physical-jetson-eval-2026-12-19.json`)
- **ESP32 MicroPython firmware (`firmware/lopy4/`)** — Zero-dependency canonical Levis, CoAP RFC 7252 CON, and MQTT 3.1.1 QoS 1 node for Pycom LoPy4 + Pysense (`SI7006A20` I²C sensor) verified bit-for-bit against golden fixtures
- **SVG figure generation** — Dependency-free benchmark charts via `p2p_icn_protocol.manuscript`
- **Golden fixtures** — 8 binary `.bin` files (including binary AEAD) for cross-language interop verification
- **76 pytest tests** — Full coverage of packet, flow, auth, binary AEAD, fragmentation, gateway FIB/CS, resilience, transport, and ESP32 MicroPython codec (201 leaf tests combined with Go `v2` and TypeScript)
- **Automated 3-language interop verifier** — `scripts/verify_interop.py` verifies all 8 golden `.bin` fixtures and 8 stress scenarios match identically across Python, TypeScript, and Go
- **Plain-English Concept Guide** — [docs/CONCEPT-GUIDE.md](docs/CONCEPT-GUIDE.md) explains Levis end to end in under 5 minutes

## Layout

```
src/p2p_icn_protocol/
├── __init__.py          # Public API
├── protocol.py          # Packet + FlowState + AuthenticatedChannel
├── secure_channel.py    # +33 B BinarySecureChannel (ChaCha20-Poly1305 AEAD + RFC 6479 anti-replay)
├── gateway.py           # Bounded LRU FIBTable, ContentStore, and PoolGateway
├── hash.py              # Blake2b-224 + Internet checksum
├── fragmentation.py     # MTU-aware split/reassemble
├── builder.py           # Packet factory functions
├── resilience.py        # Stress matrix runner
├── transport.py         # Codec + loopback benchmarks
├── manuscript.py        # SVG figure generation
├── demo.py              # Minimal happy-path exchange
├── udp_transport.py     # UDP multicast transport
├── tcp_transport.py     # TCP client + server
firmware/lopy4/
├── levis_mpy.py         # Zero-dependency ESP32 MicroPython Levis codec + Blake2b-224 + SI7006A20
├── node_app.py          # Event-driven IEEE 802.11n Levis + CoAP + MQTT QoS 1 sensor node
└── flash_and_run.py     # Reusable Pycom LoPy4 uploader, microbenchmark, and Wi-Fi controller
scripts/
├── verify_interop.py    # Automated 3-language golden fixture + stress matrix verifier
├── setup_wifi_ap.sh     # One-command TP-Link AR9271 IEEE 802.11n AP + DHCP + Mosquitto helper
├── eval_physical_wifi.py# Live IEEE 802.11n Wi-Fi benchmark + tcpdump airtime capture
└── eval_physical_jetson.py # Physical Jetson Nano B01 cross-compile, AEAD & Pion DTLS runner
tests/
├── test_protocol.py     # Core protocol, AEAD, gateway, and transport tests
└── test_lopy4_firmware.py # ESP32 MicroPython codec golden-fixture regression tests
fixtures/
├── packet-*.bin         # Golden wire-format fixtures
├── envelope-auth.bin    # Reference HMAC-SHA256 JSON envelope fixture
├── envelope-aead.bin    # Production +33 B ChaCha20-Poly1305 AEAD fixture
└── README.md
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
uv run pytest -q                                    # 76 tests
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
| **TypeScript** | [`jayluxferro/levis-ts-client`](https://github.com/jayluxferro/levis-ts-client) | Browser & Node.js client library (51 tests) |
| **Go** | [`jayluxferro/levis`](https://github.com/jayluxferro/levis) | Embedded Linux targets (`v2`: 74 leaf tests, native Pion DTLS 1.2 PSK, 6.21–11.61 MB peak RSS) |

All three share the same wire format, FlowState semantics, and pass the same 8-scenario stress matrix and 8 golden binary fixtures (with the ESP32 MicroPython port verified bit-for-bit against the packet fixtures).

## Physical Hardware Validation

- **IEEE 802.11n Wireless Sensor Testbed (`artifacts/physical-wifi-eval-2026-12-19.json`):** Pycom LoPy4 + Pysense (ESP32, MicroPython `1.20.2.r0`, live `SI7006A20` temp/humidity sensor) ↔ TP-Link AR9271 AP (`ath9k_htc`, 2.4 GHz Ch 6, `65 MBit/s MCS 7`, `-6 dBm`, `100%` delivery across 1,400+ exchanges). Levis UDP 3-Way completes in `22.05–26.13 ms` (**9.5×–11.1× faster** than MQTT 3.1.1 QoS 1 at `244.95–247.42 ms` with `TCP_NODELAY=1`), and Pool Gateway Content Store caching (`69.5%` hit ratio) reduces mean RTT by `64.6%` (`23.25 → 8.23 ms`) while cutting ESP32 wireless frames/bytes by `69.5%` (`600 → 183` frames).
- **NVIDIA Jetson Nano B01 Edge Node (`artifacts/physical-jetson-eval-2026-12-19.json`):** Quad-core ARM Cortex-A57 (4 GB RAM, `MAXN` mode) passes all 8 golden `.bin` fixtures bit-for-bit, achieves a **10.05×** on-device AEAD speedup (`6.56 µs` vs. `65.94 µs` JSON HMAC), and sustains `2.52–5.96 ms` cross-host encrypted RTTs across `BinarySecureChannel` TCP and native Pion DTLS 1.2 PSK (`12.81–13.37 ms` handshakes).

## Future Work (Post-Publication Roadmap)

The converged v2 protocol, multi-VM evaluations, and physical IEEE 802.11n + Jetson Nano B01 testbed are complete. Follow-on research directions requiring additional instrumentation or scale include:

- Multi-STA wireless contention, sub-GHz IEEE 802.15.4 / LoRaWAN links, and inline DC power metering (mJ/KB)
- Bare-metal C port for sub-64 KB Class-0 MCUs, DTLS 1.3 session resumption across all language bindings, and >100-node multi-subnet mesh churn

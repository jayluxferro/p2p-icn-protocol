# Levis Protocol — Plain-English Concept Guide

> **Goal:** Understand *why* Levis exists, *how* it works from first principles, and *how to verify it yourself* across Python, Go, and TypeScript — in under 5 minutes.

---

## 1. The One-Sentence Idea

**Levis lets IoT devices ask the local network for *data by name* instead of talking through a central broker — using one tiny 39-byte binary header that works identically in Python, Go, and TypeScript over standard UDP, TCP, and WebSockets.**

---

## 2. Why Do We Need This? (The Analogy)

Imagine a smart building with temperature sensors, Raspberry Pi gateways, and a browser dashboard.

- **Today’s Brokered IoT (MQTT / Cloud-First):**
  Every sensor connects to one central post office (the broker). Even if a sensor and a gateway are sitting two meters apart in the same room, every message detours through the broker. If the broker crashes or loses internet access, local coordination stops.
- **Full NDN (Named Data Networking):**
  NDN removes the broker by letting devices request data by name (`"ndn/local/sensor/temperature"`). That’s clean in theory, *but* full NDN requires variable-length TLV packets, cryptographic signatures on every data packet, and a heavyweight router daemon — overkill for tiny edge nodes and browsers.
- **Levis (The Practical Middle Ground):**
  Think of walking into a room and calling out a topic hash: *"Who has the latest temperature?"* Whichever peer has it raises its hand (`DiscoveryResponse`), and you immediately switch to a direct, reliable, verified conversation (`Request → Response → Acknowledgment`) — no broker, no custom kernel/MAC-layer hacks, and only **39 bytes of fixed header**.

```
Brokered IoT (MQTT):   Sensor ──► Central Broker ──► Gateway   (Single point of failure)
Levis (P2P ICN):       Sensor ◄─── Direct P2P ────► Gateway    (Discovered by content hash)
```

---

## 3. How One Complete Exchange Works

Suppose a **Python or TypeScript consumer** wants `"ndn/local/sensor/temperature"`, served by a **Go IoT sensor** on the same network. Neither knows the other’s IP address yet.

```mermaid
sequenceDiagram
    participant C as Consumer (Python / TS)
    participant M as UDP Multicast (239.255.0.1:5683)
    participant P as Producer (Go IoT Node)

    Note over C,P: Both sides hash "ndn/local/sensor/temperature" → 28-byte Blake2b-224 digest H

    C->>M: 1. DiscoveryRequest (H, {"probe":true}) [53 bytes]
    M->>P: Multicast fan-out
    P-->>C: 2. DiscoveryResponse (H, {"services":["ndn/local/sensor/temperature"]})
    Note over C: Consumer caches H → Producer IP:port (local FIB)

    C->>P: 3. Request (H, seq=7, {"flow_id":"flow-7","interest":"ndn/local/sensor/temperature"}) [TCP]
    Note over C,P: Mirrored FlowState binds (flow_id, seq=7, H) → awaiting_response (local PIT)
    P->>C: 4. Response (H, seq=7, {"flow_id":"flow-7","data":"24.1C"})
    Note over C,P: Verifies binding & stores Blake2b-224 fingerprint → awaiting_ack
    C->>P: 5. Acknowledgment (H, seq=7, {"flow_id":"flow-7","ok":true})
    Note over C,P: Marks completed & caches "flow-7" (8-entry replay cache)
```

### Notice What Happens Under the Hood
1. **Plaintext names never bloat packet headers.** Whether your topic name is `"temp"` or `"building-a/floor-3/room-302/hvac/temperature/celsius"`, its wire identifier is always **exactly 28 bytes** (`Blake2b-224`).
2. **Standard IP networks work out of the box.** You do *not* need custom Wi-Fi drivers or MAC-layer patches. UDP multicast handles local discovery; TCP handles reliable request/response flows; WebSockets bridge browsers. IP addresses are just temporary underlay locators.
3. **NDN ideas without an NDN daemon:**
   - **FIB (Forwarding Table):** Built automatically from `DiscoveryResponse` replies (`hash → IP:port`).
   - **PIT (Pending Interest Table):** Handled per-flow by the `FlowState` state machine.
   - **CS / Negative Cache:** Deterministic hashes enable local response caching, while an 8-entry completed-flow cache rejects stale replays.

---

## 4. Anatomy of a Levis Packet (39 Bytes Fixed)

Every packet — across Python, Go, and TypeScript — has the exact same binary layout:

```
 Byte:   0                    27 28     29      32 33      36 37   38  39+
        +-----------------------+------+----------+----------+-------+-------------------+
        |  ndnPayloadHash (28B) | Type | seqNum   | seqLen   | csum  | optionalData      |
        |  Blake2b-224 digest   | (1B) | uint32BE | uint32BE | (2B)  | UTF-8 JSON        |
        +-----------------------+------+----------+----------+-------+-------------------+
        |<--------- RFC 1071 Internet Checksum (bytes 0–36) -------->|
```

| Field | Size | Plain-English Meaning |
|-------|------|-----------------------|
| `ndnPayloadHash` | 28 B | Fingerprint of the content name (`Blake2b-224`). Same name = same 28 bytes on every device. |
| `msgType` | 1 B | What kind of packet this is: `0` DiscoveryReq, `1` DiscoveryResp, `2` Request, `3` Response, `4` Ack. |
| `seqNum` | 4 B | Sequence number for a flow (or 0-based fragment index if split across MTU). |
| `seqLen` | 4 B | `1` for normal packets, or total fragment count `N` when fragmented. |
| `checksum` | 2 B | Fast RFC 1071 header checksum over bytes `0–36` (12.46 ns in Go — 4.58x faster than SHA-256). Catches accidental bit flips before parsing JSON. |
| `optionalData` | var | Canonical UTF-8 JSON carrying `flow_id`, `interest`, `data`, or `ok`. |

**Why this saves bandwidth:** Compared to sending the same fields as canonical JSON, the 39-byte binary header cuts average packet size by **46.84%** (from 139.25 B down to 74.75 B — and **55.46%** on Discovery probes).

---

## 5. Why `FlowState` Matters (18 Rules Made Simple)

Real IoT networks drop, duplicate, and reorder packets — and malicious peers can try to inject fake responses. Every Levis endpoint runs the same **5-state, 18-rule state machine**:

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> awaiting_response: Request (R1: bind flow_id, seq, H)
    awaiting_response --> awaiting_response: Identical retry <= 2 (R4)
    awaiting_response --> awaiting_ack: Matching Response (R2: save fingerprint)
    awaiting_ack --> awaiting_ack: Identical duplicate Response (R13)
    awaiting_ack --> completed: Matching ACK (R3: cache flow_id, cap 8)
    awaiting_response --> timed_out: Retries > 2 (R7) or ticks > 3 (R8)
    awaiting_ack --> timed_out: Ticks > 3 (R8)
    timed_out --> awaiting_response: Fresh Request (R18: reset)
    completed --> awaiting_response: New flow_id Request
```

Four intuitive safety properties enforced by those rules:
1. **Benign duplicates are fine; poisoning is blocked.** If two identical `Response` copies arrive over a noisy link (same full-packet Blake2b-224 fingerprint), Levis shrugs and tolerates it (Rule 13). If a second `Response` arrives with *different* data (e.g., `"99.0C"` instead of `"24.1C"`), Levis rejects it immediately (Rule 14).
2. **Reordering is caught.** An `Acknowledgment` arriving before a `Response` is rejected (Rule 9).
3. **Bounded retries prevent infinite storms.** Default settings (`timeout_steps=3`, `max_retries=2`) recover cleanly from up to **2 consecutive lost responses** and time out cleanly on the 3rd.
4. **Old flows can't haunt new flows.** The 8-entry completed-flow cache rejects late replays even if a brand-new flow reuses the same `seqNum` (Rules 15–16). Discovery packets never touch flow state (Rule 17), so discovery traffic can never starve active flows.

---

## 6. Two-Layer Security Model (Clear Boundaries)

| Layer | What It Protects Against | What It Does *Not* Do |
|-------|--------------------------|-----------------------|
| **RFC 1071 Checksum (built-in)** | Accidental bit corruption in the 39-byte header | Not cryptographic; does not stop an attacker |
| **`AuthenticatedChannel` (HMAC-SHA256)** | Forgery, payload tampering, cross-channel injection, and nonce replay (32-nonce sliding window) across Python, Go, and TS | Does not encrypt payloads (no confidentiality) or do key exchange |
| **DTLS PSK Transport (`deploy/dtls.py`)** | Full encryption + session security over UDP when backed by native DTLS 1.3 | Note: standard Python 3.12 lacks `ssl.PROTOCOL_DTLS`, so `deploy/dtls.py` uses an emulated PSK UDP stand-in for testing until linked with native DTLS 1.3 |

---

## 7. Three Languages, One Protocol (Verified Results)

All three repositories implement the exact same specification:

| Repository | Language | Best Role | Unit Tests | Peak RAM (256 MB Linux VM) |
|------------|----------|-----------|------------|----------------------------|
| `../levis-go` (`v2`) | Go | Embedded Linux sensors/aggregators (Pi, Jetson) | 71 leaf (`75 go test` lines) | **6.21 – 8.17 MB** |
| `./` (`p2p-icn-protocol`) | Python | Research harness, gateways, benchmarks | 67 (`pytest`) | 19.30 – 20.54 MB |
| `../levis-ts-client` | TypeScript | Web browsers + Node.js WebSocket bridges | 49 (`node:test`) | 54.99 – 56.97 MB |

**Live multi-VM highlights** (3 hardware-isolated Linux 6.12 ARM64 VMs, 1 vCPU / 256 MB each, 64–1024 B payloads):
- **Python → Go TCP RTT:** `0.115–0.120 ms` plain / `0.135–0.176 ms` authenticated (`0.192–0.214 ms` at 0 B warm-up)
- **TypeScript → Go TCP RTT:** `0.128–0.142 ms` plain / `0.158–0.203 ms` authenticated (`0.222–0.241 ms` at 0 B warm-up)
- **Python → TypeScript UDP Multicast Discovery:** `50/50` replies, `0.301 ms` median RTT (`0.697 ms` mean, `0.789 ms` p95)

### Head-to-Head vs. CoAP (RFC 7252) and Brokered MQTT 3.1.1 (Mosquitto)

Measured across 3 Alpine 3.22 ARM64 VMs (`artifacts/ieee-access-baselines-2026-12-19.json`, 200 iters/point; Mosquitto 2.0.21 with `set_tcp_nodelay true`, 1.31 MB broker RSS):

| Payload | Levis 3-Way P2P (Wire / Mean RTT) | CoAP RFC 7252 CON (2-pkt) | MQTT 3.1.1 QoS 1 (2-Hop Brokered) | Levis Wire Savings vs. MQTT |
|---:|---:|---:|---:|---:|
| 64 B | 348 B / 0.271–0.301 ms | 171 B / 0.206 ms | 426 B / 0.368 ms | **-18.3%** |
| 256 B | 735 B / 0.193–0.195 ms | 555 B / 0.112 ms | 1196 B / 0.220 ms | **-38.5%** |
| 512 B | 1247 B / 0.198–0.199 ms | 1067 B / 0.106 ms | 2220 B / 0.225 ms | **-43.8%** |
| 1024 B | 2274 B / 0.196–0.213 ms | 2091 B / 0.113 ms | 4268 B / 0.193 ms | **-46.7%** |

Under a **0%–20% one-way stochastic UDP loss sweep** (80 flows/rate, `10 ± 4 ms` simulated Wi-Fi RTT, `max_retries=2`, 25 ms RTO), Levis UDP achieves **100% / 100% / 100% / 93.75%** delivery vs. CoAP CON's **100% / 98.75% / 97.50% / 91.25%**.

---

## 8. Verify Everything Yourself (3 Commands)

From the `p2p-icn-protocol/` directory:

```bash
# 1. Run Python, Go, and TypeScript unit tests (187 leaf tests total)
uv run pytest -q
(cd ../levis-go && go test ./v2/... ./v2_test/...)
(cd ../levis-ts-client && npm test)

# 2. Mechanically verify all 7 golden .bin fixtures + 8 stress scenarios match across Python, TS, and Go
uv run python scripts/verify_interop.py

# 3. Rebuild the 13-page IEEE Access manuscript PDF cleanly
(cd paper && latexmk -pdf Levis-IEEE-Access.tex)
```

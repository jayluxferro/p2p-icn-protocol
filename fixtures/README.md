# Levis Protocol Golden Fixtures

Generated from the Python reference implementation (`p2p-icn-protocol`).

These binary files are the canonical wire-format references for the 39-byte Levis header (28-byte Blake2b-224 content hash + 1-byte `msgType` + 4-byte `seqNum` + 4-byte `seqLen` + 2-byte RFC 1071 header checksum over bytes 0–36) plus UTF-8 JSON `optionalData`. All three implementations (Python, TypeScript, Go) must decode them identically.

## Files

| File | Description |
|------|-------------|
| `packet-discovery.bin` | DiscoveryRequest (`msgType = 0`) |
| `packet-request.bin` | Request with `flow_id` (`msgType = 2`) |
| `packet-response.bin` | Response with `data` and `flow_id` (`msgType = 3`) |
| `packet-ack.bin` | Acknowledgment with `ok` and `flow_id` (`msgType = 4`) |
| `packet-fragmented-0.bin` | Fragment 0 of 2 for a fragmented Response |
| `packet-fragmented-1.bin` | Fragment 1 of 2 for a fragmented Response |
| `envelope-auth.bin` | `AuthenticatedChannel` HMAC-SHA256 envelope (`channel_id = "lan-a"`, test secret `"levis-golden-fixture-key"`) |
| `envelope-aead.bin` | `BinarySecureChannel` +33 B ChaCha20-Poly1305 AEAD envelope (`channel_id = "lan-a"`, `salt = 0x11223344`, `counter = 1`, test secret `"levis-golden-fixture-key"`) |

## Cross-Language Verification

Run the automated three-language interoperability check from the repository root:

```bash
uv run python scripts/verify_interop.py
```

This verifies that:
1. Python, TypeScript (`../levis-ts-client`), and Go (`../levis-go`) all decode every `.bin` fixture in this directory (including fragment reassembly and `AuthenticatedChannel` verification) to identical fields.
2. All three stress-matrix runners produce structurally identical JSON output across all 8 deterministic scenarios, `loss_sweep`, `transport_profile`, and `manuscript_summary` (excluding only the `generated_at` timestamp).

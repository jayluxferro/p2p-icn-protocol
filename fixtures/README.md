# Levis Protocol Golden Fixtures

Generated from Python p2p-icn-protocol.

These binary files are the canonical wire-format references. All three
implementations (Python, TypeScript, Go) must decode them identically.

## Files

| File | Description |
|------|-------------|
| packet-discovery.bin | DiscoveryRequest (msgType 0) |
| packet-request.bin | Request with flow_id (msgType 2) |
| packet-response.bin | Response with data (msgType 3) |
| packet-ack.bin | Acknowledgment (msgType 4) |
| packet-fragmented-*.bin | Fragments of a larger response |
| envelope-auth.bin | AuthenticatedChannel HMAC envelope |

## Verification



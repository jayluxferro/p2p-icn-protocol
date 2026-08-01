# Live LLM claim-boundary probe (2026-04-10T03:20:41+00:00)

- provider: `openai-codex`
- model: `gpt-5.4`
- baseline commit: `a8879e8cc5df5de9e5f0120b09f49779b9d52d55`
- cases probed: `3`
- claim counts: `{"bounded_transport_or_security_signal": 3}`
- primary gap counts: `{"authenticated_first_packet_provenance_missing": 2, "heterogeneous_live_validation_missing": 1}`
- target section counts: `{"limitations": 3}`
- tighten limitations: `3` / `3`
- mean confidence: `0.933333`

## Case outputs
- `overall-manuscript-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.91` | recommended_edit=State that the artifact demonstrates bounded timeout/replay rejection and byte-overhead signals only, and explicitly defer deployment/security claims pending authenticated first-packet provenance, heterogeneous live validation, and constrained-device measurements. | rationale=Deterministic stress cases support bounded replay/timeout handling and byte trade-offs, while loopback metrics quantify implementation overhead. But the evidence remains simulator/localhost bounded, does not authenticate the first valid-looking packet, and lacks constrained-device measurements, so deployment-ready positioning is not supported.
- `transport-framing-claim-boundary`: `bounded_transport_or_security_signal` | primary_gap=`heterogeneous_live_validation_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.95` | recommended_edit=Limit the claim to wire-byte reductions observed in loopback and deterministic stress scenarios, and remove any implication of general latency gains or deployment readiness on real IoT network paths. | rationale=The evidence consistently supports lower wire-byte usage for binary framing in bounded loopback and stress tests. It does not justify broader transport-performance or deployment claims, because authenticated p95 latency is worse than JSON and no multi-hop, wireless-contention, or gateway-mediated validation is included.
- `security-boundary-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.94` | recommended_edit=Recast security claims as bounded replay/duplicate-handling results, add a limitations sentence that first-packet authenticity is out of scope, and state deployment requires layered DTLS/object-security plus broader heterogeneous validation. | rationale=The packet demonstrates bounded flow-binding, stale replay rejection, checksum checks, and duplicate-response handling in specified retry/reorder scenarios. It also explicitly disclaims authenticating the first valid-looking packet and lacks heterogeneous attacker or compromised-device validation, so only a bounded security signal is supported.

This packet is a bounded live reviewer-simulation audit of manuscript claim framing, not a substitute for new network experiments.

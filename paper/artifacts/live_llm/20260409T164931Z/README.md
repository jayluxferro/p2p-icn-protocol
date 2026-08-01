# Live LLM claim-boundary probe (2026-04-09T16:49:31+00:00)

- provider: `openai-codex`
- model: `gpt-5.4`
- baseline commit: `d379a97c1a1787e78e4556b78bb481ad442e96c5`
- cases probed: `3`
- claim counts: `{"bounded_transport_or_security_signal": 3}`
- primary gap counts: `{"authenticated_first_packet_provenance_missing": 2, "heterogeneous_live_validation_missing": 1}`
- target section counts: `{"conclusion": 1, "limitations": 2}`
- tighten limitations: `3` / `3`
- mean confidence: `0.933333`

## Case outputs
- `overall-manuscript-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.9` | recommended_edit=Limit claims to bounded replay/timeout and byte-overhead signals; explicitly state that first-packet provenance is unauthenticated and that heterogeneous deployment and constrained-device measurements remain future work. | rationale=Deterministic stress cases and localhost benchmarks support limited byte-overhead and replay/timeout behavior claims. They do not establish authenticated provenance for the first valid-looking packet, and the live-network and device-side evidence remains too narrow for deployment-level conclusions.
- `transport-framing-claim-boundary`: `bounded_transport_or_security_signal` | primary_gap=`heterogeneous_live_validation_missing` | target_section=`conclusion` | tighten_limitations=`True` | confidence=`0.95` | recommended_edit=State that binary framing reduced wire bytes in loopback and stress-bundle tests, with mixed authenticated-latency effects, and remove any implication of validated gains on multi-hop, wireless, or gateway-mediated deployments. | rationale=Evidence supports only a bounded transport claim: binary framing consistently lowers wire bytes in the reported scenarios, while authenticated latency changes are slight and mixed, and no heterogeneous live path validation is provided.
- `security-boundary-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.95` | recommended_edit=Revise security claims to bounded replay/duplicate-response handling under the tested scenarios, and add a limitations sentence that first-packet authentication and deployment provenance require DTLS/object-security layers plus broader live validation. | rationale=The packet supports only bounded evidence of flow-identity binding, replay rejection, and duplicate-response handling after retries. It explicitly disclaims authenticating the first valid-looking packet and lacks heterogeneous attacker or compromised-device validation, so deployment claims are not supported.

This packet is a bounded live reviewer-simulation audit of manuscript claim framing, not a substitute for new network experiments.

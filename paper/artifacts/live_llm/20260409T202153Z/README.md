# Live LLM claim-boundary probe (2026-04-09T20:21:53+00:00)

- provider: `openai-codex`
- model: `gpt-5.4`
- baseline commit: `8bf5021e8472e0c2e4985bcfc82ab60323a21799`
- cases probed: `3`
- claim counts: `{"bounded_transport_or_security_signal": 3}`
- primary gap counts: `{"authenticated_first_packet_provenance_missing": 2, "heterogeneous_live_validation_missing": 1}`
- target section counts: `{"limitations": 3}`
- tighten limitations: `3` / `3`
- mean confidence: `0.933333`

## Case outputs
- `overall-manuscript-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.9` | recommended_edit=State that results show only bounded replay/timeout rejection and byte-overhead differences; explicitly note unauthenticated first-packet provenance, localhost-only authenticated benchmarks, and missing constrained-device measurements. | rationale=The packet supports limited claims: deterministic rejection of specific replay/ordering cases, bounded loss-budget behavior, and lower binary wire bytes versus JSON with similar loopback RTT. It does not support deployment guidance because first-packet identity remains unauthenticated, authenticated tests are localhost-only, and no constrained-device resource data are reported.
- `transport-framing-claim-boundary`: `bounded_transport_or_security_signal` | primary_gap=`heterogeneous_live_validation_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.95` | recommended_edit=State that binary framing reduced wire bytes in loopback and deterministic stress tests, with only slight mean RTT gains and worse authenticated p95; defer broader latency or deployment claims pending multi-hop and wireless validation. | rationale=The packet consistently shows lower wire bytes for binary framing in bounded loopback and stress conditions. But authenticated latency gains are mixed because p95 worsens, and there is no multi-hop, wireless-contention, or gateway-path validation. That supports only a bounded transport-efficiency signal.
- `security-boundary-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.95` | recommended_edit=Recast the security claim as bounded replay/duplicate-handling behavior and state that authenticated provenance for the first accepted packet requires external DTLS/object-security layers plus broader heterogeneous validation. | rationale=The packet supports limited prototype security signals: replay, reorder, and duplicate-response rejection in stated bounded scenarios. It explicitly disclaims first-packet authentication and lacks heterogeneous attacker or compromised-device evaluation, so deployment-ready security claims are not evidence-supported.

This packet is a bounded live reviewer-simulation audit of manuscript claim framing, not a substitute for new network experiments.

# Live LLM claim-boundary probe (2026-04-09T11:09:41+00:00)

- provider: `openai-codex`
- model: `gpt-5.4`
- baseline commit: `20d230ecf89c74b28c458413d208b279fc6c0980`
- cases probed: `3`
- claim counts: `{"bounded_transport_or_security_signal": 3}`
- primary gap counts: `{"authenticated_first_packet_provenance_missing": 2, "heterogeneous_live_validation_missing": 1}`
- target section counts: `{"limitations": 3}`
- tighten limitations: `3` / `3`
- mean confidence: `0.923333`

## Case outputs
- `overall-manuscript-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.9` | recommended_edit=Recast the paper as bounded prototype evidence, limiting claims to byte/RTT trade-offs and replay/timeout rejection under stated scenarios, and explicitly defer broader security claims until authenticated first-packet provenance is added. | rationale=The packet supports reproducible bounded signals: deterministic rejection of several replay/stale-response cases plus loopback byte and RTT comparisons. It does not justify deployment guidance because the first acceptable packet lacks authenticated provenance, and broader live heterogeneous and constrained-device validation remain absent.
- `transport-framing-claim-boundary`: `bounded_transport_or_security_signal` | primary_gap=`heterogeneous_live_validation_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.93` | recommended_edit=Revise claims to: binary framing reduced wire bytes in loopback and stress-bundle tests; do not generalize latency or deployment benefit beyond these bounded scenarios without heterogeneous live-network validation. | rationale=The packet consistently shows lower wire bytes for binary framing in loopback and deterministic stress tests, but latency gains are mixed once authentication is added and no multi-hop, wireless, or gateway-mediated path is tested. That supports a bounded transport claim, not operational readiness.
- `security-boundary-positioning`: `bounded_transport_or_security_signal` | primary_gap=`authenticated_first_packet_provenance_missing` | target_section=`limitations` | tighten_limitations=`True` | confidence=`0.94` | recommended_edit=State that evidence supports bounded replay/duplicate-handling only; relocate any deployment-security language to limitations and require DTLS/object security for first-packet authenticated provenance plus future heterogeneous attacker validation. | rationale=The packet supports specific bounded controls and validated behaviors for replay, reorder, and duplicate handling. It explicitly disclaims first-packet authentication and production deployment without layered DTLS/object security, so the manuscript should avoid stronger operational security positioning.

This packet is a bounded live reviewer-simulation audit of manuscript claim framing, not a substitute for new network experiments.

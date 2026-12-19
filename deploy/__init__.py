"""P2P-ICN Levis deployment and benchmarking tools.

Modules:
    benchmark.py    — Client-side benchmark runner (latency, discovery, throughput)
    dtls.py         — DTLS 1.3 transport security layer (PSK mode)
    harness.py      — Multi-device orchestration (SSH, deploy, collect)
    profiler.py     — Constrained-device resource profiling (RAM, CPU, threads)
    integration.sh  — Container-based multi-node integration tests
    run.sh          — Full benchmark pipeline (discover → deploy → run → collect)
"""

__version__ = "0.1.0"

from pathlib import Path

from .builder import (
    build_ack,
    build_discovery,
    build_packet,
    build_request,
    build_response,
    fixture_flow_id,
    new_flow_id,
)
from .hash import blake2b224, content_hash, internet_checksum16
from .protocol import (
    AuthenticatedChannel,
    FlowState,
    Packet,
    build_discovery_response,
)
from .secure_channel import (
    AEAD_OVERHEAD_BYTES,
    AEAD_REPLAY_WINDOW,
    BinarySecureChannel,
)
from .resilience import (
    build_stress_bundle,
    run_matrix,
    run_stress_matrix,
    save_matrix,
    save_stress_bundle,
)
from .transport import (
    build_benchmark_samples,
    build_transport_benchmark_bundle,
    run_transport_benchmark,
    save_transport_benchmark,
    save_transport_benchmark_bundle,
)
from .fragmentation import (
    DEFAULT_MTU,
    LEVIS_HEADER_SIZE,
    fragment_packet,
    reassemble_fragments,
)
from .gateway import CacheEntry, ContentStore, FIBRoute, FIBTable, PoolGateway
from .tcp_transport import TcpServer, TcpTransport
from .udp_transport import UdpTransport


def build_figure_pack(payload: dict) -> dict[str, str]:
    from .manuscript import build_figure_pack as _build_figure_pack

    return _build_figure_pack(payload)


def save_figure_pack(payload: dict, output_dir: Path) -> list[Path]:
    from .manuscript import save_figure_pack as _save_figure_pack

    return _save_figure_pack(payload, output_dir)


__all__ = [
    "AEAD_OVERHEAD_BYTES",
    "AEAD_REPLAY_WINDOW",
    "AuthenticatedChannel",
    "BinarySecureChannel",
    "CacheEntry",
    "ContentStore",
    "FIBRoute",
    "FIBTable",
    "FlowState",
    "Packet",
    "PoolGateway",
    "blake2b224",
    "content_hash",
    "internet_checksum16",
    "DEFAULT_MTU",
    "LEVIS_HEADER_SIZE",
    "fragment_packet",
    "reassemble_fragments",
    "build_ack",
    "build_benchmark_samples",
    "build_transport_benchmark_bundle",
    "build_discovery",
    "build_packet",
    "build_request",
    "build_response",
    "build_figure_pack",
    "build_stress_bundle",
    "fixture_flow_id",
    "new_flow_id",
    "run_matrix",
    "run_stress_matrix",
    "save_figure_pack",
    "save_matrix",
    "save_stress_bundle",
    "save_transport_benchmark",
    "save_transport_benchmark_bundle",
    "run_transport_benchmark",
    "TcpServer",
    "TcpTransport",
    "UdpTransport",
]

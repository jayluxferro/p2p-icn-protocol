"""Packet builder functions — re-exported from protocol.py.

All builder functions accept human-readable content names and
hash them to 28-byte Blake2b-224 digests before constructing
Packet objects.

For the canonical implementations, see ``protocol.py``.
"""

from .protocol import (
    build_ack,
    build_discovery,
    build_packet,
    build_request,
    build_response,
    fixture_flow_id,
    new_flow_id,
)

__all__ = [
    "build_ack",
    "build_discovery",
    "build_packet",
    "build_request",
    "build_response",
    "fixture_flow_id",
    "new_flow_id",
]

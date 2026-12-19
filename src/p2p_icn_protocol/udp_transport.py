"""UDP multicast transport for Levis discovery and broadcast (§1.9)."""

from __future__ import annotations

import socket
import struct
from collections.abc import Callable

from .protocol import Packet


class UdpTransport:
    """UDP multicast transport for Levis packets.

    Joins a multicast group on ``bind()``, sets ``SO_REUSEADDR``,
    and dispatches received packets to registered callbacks.
    """

    def __init__(
        self,
        multicast_address: str = "239.255.0.1",
        port: int = 5683,
        bind_address: str = "0.0.0.0",
    ) -> None:
        self.multicast_address = multicast_address
        self.port = port
        self.bind_address = bind_address
        self._sock: socket.socket | None = None
        self._handlers: list[Callable[[Packet, tuple[str, int]], None]] = []

    def bind(self) -> None:
        """Create socket, join multicast group."""
        if self._sock is not None:
            return

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_address, self.port))

        mreq = struct.pack(
            "4s4s",
            socket.inet_aton(self.multicast_address),
            socket.inet_aton(self.bind_address),
        )
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(0.1)
        self._sock = sock

    def close(self) -> None:
        """Leave multicast group and close socket."""
        if self._sock is None:
            return
        try:
            mreq = struct.pack(
                "4s4s",
                socket.inet_aton(self.multicast_address),
                socket.inet_aton(self.bind_address),
            )
            self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, mreq)
        except OSError:
            pass
        self._sock.close()
        self._sock = None

    def send(self, packet: Packet) -> None:
        """Encode and send a Levis packet to the multicast group."""
        if self._sock is None:
            raise RuntimeError("UdpTransport not bound")
        self._sock.sendto(packet.encode_levis(), (self.multicast_address, self.port))

    def on_packet(
        self, callback: Callable[[Packet, tuple[str, int]], None]
    ) -> None:
        """Register a callback for received packets."""
        self._handlers.append(callback)

    def recv_once(self, timeout: float = 0.5) -> bool:
        """Block up to *timeout* seconds for one datagram.

        Returns ``True`` if a packet was received and dispatched.
        """
        if self._sock is None:
            raise RuntimeError("UdpTransport not bound")
        self._sock.settimeout(timeout)
        try:
            data, addr = self._sock.recvfrom(65535)
            packet = Packet.decode_levis(data)
            for handler in self._handlers:
                handler(packet, addr)
            return True
        except TimeoutError:
            return False

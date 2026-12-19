"""TCP unicast transport for point-to-point Levis request/response (§1.9).

Frame format: 4-byte big-endian length prefix + packet bytes.
TCP_NODELAY is enabled to avoid Nagle-algorithm delays.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable

from .protocol import Packet

MAX_FRAME_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap against OOM frame-length DoS


def _validate_frame_size(size: int) -> int:
    if size == 0 or size > MAX_FRAME_BYTES:
        raise ValueError(
            f"TCP frame size {size} out of bounds (allowed: 1..{MAX_FRAME_BYTES} bytes)"
        )
    return size


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Receive exactly *size* bytes from a socket."""
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("TCP connection closed")
        chunks.extend(chunk)
    return bytes(chunks)


class TcpTransport:
    """TCP client for point-to-point Levis request/response."""

    def __init__(self) -> None:
        self._sock: socket.socket | None = None

    def connect(self, host: str, port: int) -> None:
        """Connect to a TCP server."""
        sock = socket.create_connection((host, port), timeout=5.0)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock

    def send(self, packet: Packet) -> Packet:
        """Send a Levis packet and wait for a response."""
        if self._sock is None:
            raise RuntimeError("TcpTransport not connected")

        wire = packet.encode_levis()
        frame = len(wire).to_bytes(4, "big") + wire
        self._sock.sendall(frame)

        resp_len = _validate_frame_size(
            int.from_bytes(_recv_exact(self._sock, 4), "big")
        )
        resp_wire = _recv_exact(self._sock, resp_len)
        return Packet.decode_levis(resp_wire)

    def close(self) -> None:
        """Close the connection."""
        if self._sock is not None:
            self._sock.close()
            self._sock = None


class TcpServer:
    """TCP server for handling Levis requests."""

    def __init__(self) -> None:
        self._listener: socket.socket | None = None
        self._handlers: list[Callable[[Packet], Packet | None]] = []
        self._stop_event = threading.Event()

    def listen(self, port: int, host: str = "0.0.0.0") -> None:
        """Start listening on *host*:*port*."""
        self._listener = socket.create_server((host, port), backlog=4)
        self._listener.settimeout(0.5)
        thread = threading.Thread(
            target=self._accept_loop,
            name="levis-tcp-server",
            daemon=True,
        )
        thread.start()

    def on_packet(
        self, handler: Callable[[Packet], Packet | None]
    ) -> None:
        """Register a handler for incoming packets."""
        self._handlers.append(handler)

    def close(self) -> None:
        """Stop the server."""
        self._stop_event.set()
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._listener is None:
                break
            try:
                conn, _addr = self._listener.accept()
            except (TimeoutError, OSError):
                continue
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(
                target=self._handle_connection,
                args=(conn,),
                name="levis-tcp-conn",
                daemon=True,
            ).start()

    def _handle_connection(self, conn: socket.socket) -> None:
        try:
            while not self._stop_event.is_set():
                conn.settimeout(0.5)
                try:
                    header = _recv_exact(conn, 4)
                except TimeoutError:
                    continue
                except (ConnectionError, OSError):
                    break
                size = _validate_frame_size(int.from_bytes(header, "big"))
                wire = _recv_exact(conn, size)
                packet = Packet.decode_levis(wire)

                response: Packet | None = None
                for handler in self._handlers:
                    resp = handler(packet)
                    if resp is not None:
                        response = resp
                    break

                if response is not None:
                    resp_wire = response.encode_levis()
                    frame = len(resp_wire).to_bytes(4, "big") + resp_wire
                    conn.sendall(frame)
        except (ConnectionError, OSError):
            pass
        finally:
            conn.close()

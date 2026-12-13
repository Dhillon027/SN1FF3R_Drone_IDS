"""
Receives `terrain_signature_check` events from sig_prob (--sink udp://… or tcp://…).

Idle cost is one blocked thread. Events are checked and put on a queue; the
monitor loop drains it, so no detector state is shared across threads.
Bind to loopback unless sig_prob runs on another machine: anyone who can
reach the port can inject events (they can only raise alerts, not hide one).
"""

import json
import queue
import socket
import threading

MAX_LINE = 4096


def _event(raw):
    """Parsed event dict, or None if it isn't a well-formed terrain check."""
    try:
        e = json.loads(raw)
        p = float(e["p_same"])
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(e, dict) or e.get("type") != "terrain_signature_check" or not 0.0 <= p <= 1.0:
        return None
    e["p_same"] = p
    return e


class TerrainFeed:
    def __init__(self, url: str):
        proto, _, addr = url.partition("://")
        host, _, port = addr.rpartition(":")
        if proto not in ("udp", "tcp") or not host or not port.isdigit():
            raise ValueError(f"terrain feed must look like udp://127.0.0.1:5514 or tcp://…, got {url!r}")
        self.q: "queue.SimpleQueue[dict]" = queue.SimpleQueue()
        self.rejected = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, int(port)))
        if proto == "tcp":
            self.sock.listen(4)
        self._target = self._udp if proto == "udp" else self._tcp

    def start(self) -> None:
        threading.Thread(target=self._target, daemon=True, name="terrain-feed").start()

    def stop(self) -> None:
        self.sock.close()

    def _put(self, raw) -> None:
        e = _event(raw)
        if e is None:
            self.rejected += 1
        else:
            self.q.put(e)

    def _udp(self) -> None:
        while True:
            try:
                data, _ = self.sock.recvfrom(MAX_LINE)
            except OSError:
                return
            self._put(data)

    def _tcp(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c) -> None:
        with c, c.makefile("rb") as f:
            c.settimeout(5)
            try:
                for line in iter(lambda: f.readline(MAX_LINE), b""):
                    self._put(line)
            except OSError:
                pass

    def drain(self):
        """Events received since the last call."""
        out = []
        try:
            while True:
                out.append(self.q.get_nowait())
        except queue.Empty:
            return out

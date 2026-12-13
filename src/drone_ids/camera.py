"""
Camera -> obstacles for the guard.

  * CameraFeed: listens on UDP (loopback by default) for JSON obstacle reports from whatever
    reads the camera, validates them and queues them for the monitor (stdlib only, one idle thread).
        {"obstacles":[{"az":-5,"el":0,"range":22,"size":0.4,"conf":0.8}]}
        az = degrees right of the nose, el = degrees up, range and size in metres, conf 0..1.
        Or absolute: {"lat":..,"lon":..,"alt":..,"size":..}. Optional "column": true for poles/walls.
    It can only add obstacles, never remove or hide one.
  * emit(): one-line sender for your camera script.
  * detect_depth(): finds small near objects in a depth image (needs numpy and OpenCV; imported only
    when called). Depth cameras (RealSense, OAK-D, ZED...) give range directly; a plain colour
    camera cannot, so feed those through an object detector plus a range source of your own.

Example (RealSense):
    d = np.asanyarray(frames.get_depth_frame().get_data())          # uint16, millimetres
    emit(detect_depth(d, hfov_deg=87, vfov_deg=58), "udp://127.0.0.1:14570")
"""

import json
import queue
import socket
import threading

MAX_DATAGRAM = 8192
MAX_OBSTACLES = 64


def _report(raw):
    """Parsed report dict, or None if it isn't a well-formed obstacle report."""
    try:
        e = json.loads(raw)
        obs = e["obstacles"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(e, dict) or not isinstance(obs, list) or len(obs) > MAX_OBSTACLES \
            or not all(isinstance(o, dict) for o in obs):
        return None
    return e


class CameraFeed:
    def __init__(self, url: str):
        proto, _, addr = url.partition("://")
        host, _, port = addr.rpartition(":")
        if proto != "udp" or not host or not port.isdigit():
            raise ValueError(f"camera feed must look like udp://127.0.0.1:14570, got {url!r}")
        self.q: "queue.SimpleQueue[dict]" = queue.SimpleQueue()
        self.rejected = self.received = 0
        self.last_rx = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, int(port)))

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True, name="camera-feed").start()

    def stop(self) -> None:
        self.sock.close()

    def _run(self) -> None:
        import time
        while True:
            try:
                data, _ = self.sock.recvfrom(MAX_DATAGRAM)
            except OSError:
                return
            e = _report(data)
            if e is None:
                self.rejected += 1
            else:
                self.received += 1
                self.last_rx = time.time()
                self.q.put(e)

    def drain(self):
        out = []
        try:
            while True:
                out.append(self.q.get_nowait())
        except queue.Empty:
            return out


def emit(obstacles, url="udp://127.0.0.1:14570") -> None:
    """Send one report (a list of obstacle dicts) to the IDS or the standalone guard."""
    _, _, addr = url.partition("://")
    host, _, port = addr.rpartition(":")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(json.dumps({"obstacles": list(obstacles)[:MAX_OBSTACLES]}).encode(), (host, int(port)))
    finally:
        s.close()


def detect_depth(depth_mm, hfov_deg, vfov_deg=None, min_range_m=0.5, max_range_m=20.0, min_px=4, max_objects=16):
    """Near objects in a forward-looking depth image (uint16 millimetres, 0 = no reading).
    Returns obstacle dicts ready for emit(). Small things are kept: min_px is the smallest blob in
    pixels, so a thin pole 20 m away only needs to cover a few pixels. The nearest objects come first."""
    import cv2
    import numpy as np

    d = np.asarray(depth_mm)
    h, w = d.shape[:2]
    vfov = vfov_deg or hfov_deg * h / w
    near = ((d > min_range_m * 1000) & (d < max_range_m * 1000)).astype(np.uint8)
    n, labels, stats, cent = cv2.connectedComponentsWithStats(near, connectivity=8)
    found = []
    for i in range(1, n):
        x, y, bw, bh, area = stats[i]
        if area < min_px:
            continue
        rng = float(np.median(d[y:y + bh, x:x + bw][labels[y:y + bh, x:x + bw] == i])) / 1000.0
        ang_w, ang_h = bw * hfov_deg / w, bh * vfov / h        # degrees the blob covers
        size = rng * np.radians(max(ang_w, ang_h))
        found.append({"az": round(float((cent[i][0] - w / 2) * hfov_deg / w), 2),
                      "el": round(float(-(cent[i][1] - h / 2) * vfov / h), 2),
                      "range": round(rng, 2), "size": round(float(size), 2),
                      "conf": round(min(1.0, area / (4.0 * min_px)), 2)})
    found.sort(key=lambda o: o["range"])
    return found[:max_objects]

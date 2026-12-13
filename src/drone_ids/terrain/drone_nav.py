"""drone_nav.py - camera-only position tracking for a drone, feeding topo_sig.py.

Every --interval seconds it asks the camera for photos (as many as needed, up to
--burst) until one shows enough parallax against the previous keyframe, estimates
the drone's 3D position from the images alone (visual odometry), then calls
topo_sig.scan() at that position and saves the signature.

    python -m drone_ids.terrain.drone_nav map.npy --start X Y H [--yaw 0] [--cam 0] [--cell 30]
                        [--interval 5] [--burst 5] [--hfov 80] [--out sigs]

--start : starting map cell X (col), Y (row) and height above ground H (m).
          This one anchor is the only non-image input; everything after is
          computed from camera frames.
--yaw   : degrees the camera's right-axis is rotated clockwise from map +X.
--cam   : device index, stream URL or video file.
Assumes a roughly downward-looking camera, so height above ground sets the scale.
Monocular odometry drifts over time; re-anchor with a new run if needed.

Requires: opencv-python, numpy.
"""
import argparse
import math
import os
import time

import cv2
import numpy as np

from . import topo_sig


def rz(a):
    c, s = math.cos(a), math.sin(a)
    return np.array([[c, -s, 0], [s, c, 0], [0, 0, 1.0]])


class Tracker:
    """World frame = (X right, Y down on map, D down). Camera starts nadir."""

    def __init__(self, K, x_m, y_m, h, yaw=0.0, min_px=2.0, min_inl=30):
        self.K, self.min_px, self.min_inl = K, min_px, min_inl
        self.p = np.array([x_m, y_m], float)   # metres on the map
        self.h = float(h)                      # height above ground, metres
        self.R = rz(yaw)                       # camera -> world
        self.orb = cv2.ORB_create(2000)
        self.bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
        self.key = None

    def _feat(self, img):
        g = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
        kp, des = self.orb.detectAndCompute(g, None)
        return np.float32([k.pt for k in kp]).reshape(-1, 2), des

    def update(self, img):
        """Returns 'init', 'ok' (pose updated), 'still' (no parallax) or 'lost'."""
        pts, des = self._feat(img)
        if self.key is None:
            self.key = (pts, des)
            return "init"
        if des is None or self.key[1] is None:
            return "lost"
        m = self.bf.match(self.key[1], des)
        if len(m) < self.min_inl:
            return "lost"
        p1 = self.key[0][[x.queryIdx for x in m]]
        p2 = pts[[x.trainIdx for x in m]]
        if np.median(np.linalg.norm(p2 - p1, axis=1)) < self.min_px:
            return "still"
        E, mask = cv2.findEssentialMat(p1, p2, self.K, cv2.RANSAC, 0.999, 1.0)
        if E is None:
            return "lost"
        n, R, t, mask = cv2.recoverPose(E[:3], p1, p2, self.K, mask=mask)
        if n < self.min_inl:
            return "lost"
        ok = mask.ravel() > 0
        P1 = self.K @ np.hstack([np.eye(3), np.zeros((3, 1))])
        P2 = self.K @ np.hstack([R, t])
        X = cv2.triangulatePoints(P1, P2, p1[ok].T, p2[ok].T)
        X = (X[:3] / X[3]).T
        X = X[X[:, 2] > 0]
        dv = float(np.median((self.R @ X.T)[2])) if len(X) else 0.0  # vertical dist, unit baseline
        if dv <= 1e-9:
            return "lost"
        d = self.R @ (-R.T @ t).ravel() * (self.h / dv)             # metric move, world frame
        self.p += d[:2]
        self.h -= d[2]
        self.R = self.R @ R.T
        self.key = (pts, des)
        return "ok"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("map")
    p.add_argument("--start", type=float, nargs=3, required=True, metavar=("X", "Y", "H"))
    p.add_argument("--yaw", type=float, default=0.0)
    p.add_argument("--cam", default="0")
    p.add_argument("--hfov", type=float, default=80.0)
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--burst", type=int, default=5, help="max photos per interval")
    p.add_argument("--gap", type=float, default=0.2, help="seconds between photos")
    p.add_argument("--cell", type=float, default=1.0, help="metres per map cell")
    p.add_argument("--radius", type=int, default=None)
    p.add_argument("--az", type=int, default=360)
    p.add_argument("--maxelev", type=float, default=1000.0)
    p.add_argument("--cycles", type=int, default=0, help="0 = run forever")
    p.add_argument("--out", default="sigs")
    a = p.parse_args()

    dem = topo_sig.load_map(a.map, a.maxelev)
    cam = cv2.VideoCapture(int(a.cam) if a.cam.isdigit() else a.cam)

    def grab():
        ok, f = cam.read()
        if not ok:
            raise SystemExit("camera read failed")
        return f

    f = grab()
    hh, ww = f.shape[:2]
    fx = (ww / 2) / math.tan(math.radians(a.hfov) / 2)
    K = np.array([[fx, 0, ww / 2], [0, fx, hh / 2], [0, 0, 1.0]])
    x, y, h0 = a.start
    tr = Tracker(K, x * a.cell, y * a.cell, h0, math.radians(a.yaw))
    tr.update(f)
    os.makedirs(a.out, exist_ok=True)

    k = 0
    while a.cycles == 0 or k < a.cycles:
        t0 = time.time()
        res = []
        for _ in range(a.burst):
            time.sleep(a.gap)
            res.append(tr.update(grab()))
            if res[-1] == "ok":
                break
        status = "ok" if "ok" in res else "still" if "still" in res else "lost"
        cx, cy = tr.p / a.cell
        try:
            sig = topo_sig.scan(dem, cx, cy, a.cell, a.radius, a.az, tr.h)
            topo_sig.save(sig, os.path.join(a.out, f"sig_{k:04d}.npz"))
            info = f"horizon max {sig['angles'].max():.2f} deg"
        except ValueError as e:
            info = str(e)
        print(f"[{k}] {status} pos=({cx:.1f},{cy:.1f}) cells h={tr.h:.1f} m  {info}", flush=True)
        k += 1
        time.sleep(max(0.0, a.interval - (time.time() - t0)))


if __name__ == "__main__":
    main()

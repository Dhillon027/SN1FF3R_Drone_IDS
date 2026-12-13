"""topo_sig.py - horizon signature of a topographic map from a given point.

Scan:    python -m drone_ids.terrain.topo_sig scan map.npy X Y [-o sig.npz] [--cell 30] [--radius 200] [--az 360] [--height 1.7]
Compare: python -m drone_ids.terrain.topo_sig compare a.npz b.npz [--tol 1.0] [--rotate]

Map: .npy / .csv / .txt grid of elevations (metres), or a grayscale image
(PIL needed; pixel 0-255 is mapped to 0..--maxelev metres).
X = column, Y = row (cell coordinates, may be fractional).

Signature = for each azimuth, the horizon elevation angle (deg) and the
distance (m) at which that horizon occurs. Compare returns mean/max angle
difference in degrees and a same/different verdict.
"""
import argparse
import numpy as np


def load_map(path, maxelev=1000.0):
    if path.endswith(".npy"):
        return np.load(path).astype(float)
    if path.endswith((".csv", ".txt")):
        return np.loadtxt(path, delimiter="," if path.endswith(".csv") else None)
    from PIL import Image
    return np.asarray(Image.open(path).convert("L"), float) / 255.0 * maxelev


def sample(dem, x, y):
    """Bilinear sample; NaN outside the map."""
    h, w = dem.shape
    out = (x < 0) | (y < 0) | (x > w - 1) | (y > h - 1)
    x = np.clip(x, 0, w - 1.001); y = np.clip(y, 0, h - 1.001)
    x0 = x.astype(int); y0 = y.astype(int)
    fx = x - x0; fy = y - y0
    v = (dem[y0, x0] * (1 - fx) * (1 - fy) + dem[y0, x0 + 1] * fx * (1 - fy)
         + dem[y0 + 1, x0] * (1 - fx) * fy + dem[y0 + 1, x0 + 1] * fx * fy)
    return np.where(out, np.nan, v)


def scan(dem, x, y, cell=1.0, radius=None, n_az=360, obs_height=0.0):
    """Return signature dict: angles (deg) and dists (m), length n_az."""
    h, w = dem.shape
    if radius is None:
        radius = max(h, w)
    base = sample(dem, np.array([x]), np.array([y]))[0]
    if np.isnan(base):
        raise ValueError("point is outside the map")
    az = np.arange(n_az) * 2 * np.pi / n_az           # 0 = +x, clockwise on image
    d = np.arange(1, int(radius) + 1, dtype=float)    # steps in cells
    X = x + np.outer(np.cos(az), d)
    Y = y + np.outer(np.sin(az), d)
    z = sample(dem, X, Y)
    ang = np.degrees(np.arctan2(z - base - obs_height, d * cell))
    ang = np.where(np.isnan(ang), -90.0, ang)
    idx = ang.argmax(axis=1)
    rows = np.arange(n_az)
    return {"angles": ang[rows, idx], "dists": d[idx] * cell}


def compare(a, b, tol=1.0, rotate=False):
    """Compare two signatures. rotate=True ignores map orientation.
    Returns dict: same, mean_diff_deg, max_diff_deg, shift_deg."""
    A, B = a["angles"], b["angles"]
    if len(A) != len(B):
        raise ValueError("signatures need the same azimuth count")
    n = len(A)
    shifts = range(n) if rotate else [0]
    best = min(shifts, key=lambda s: np.abs(A - np.roll(B, s)).mean())
    diff = np.abs(A - np.roll(B, best))
    return {"same": bool(diff.mean() <= tol),
            "mean_diff_deg": float(diff.mean()),
            "max_diff_deg": float(diff.max()),
            "shift_deg": best * 360.0 / n}


def save(sig, path):
    np.savez(path, **sig)


def load(path):
    f = np.load(path)
    return {"angles": f["angles"], "dists": f["dists"]}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="cmd", required=True)
    a = s.add_parser("scan")
    a.add_argument("map"); a.add_argument("x", type=float); a.add_argument("y", type=float)
    a.add_argument("-o", default="sig.npz")
    a.add_argument("--cell", type=float, default=1.0, help="metres per cell")
    a.add_argument("--radius", type=int, default=None, help="cells")
    a.add_argument("--az", type=int, default=360)
    a.add_argument("--height", type=float, default=0.0)
    a.add_argument("--maxelev", type=float, default=1000.0)
    c = s.add_parser("compare")
    c.add_argument("a"); c.add_argument("b")
    c.add_argument("--tol", type=float, default=1.0, help="mean deg diff counted as same")
    c.add_argument("--rotate", action="store_true")
    r = p.parse_args()
    if r.cmd == "scan":
        sig = scan(load_map(r.map, r.maxelev), r.x, r.y, r.cell, r.radius, r.az, r.height)
        save(sig, r.o)
        print(f"saved {r.o}  (max horizon {sig['angles'].max():.2f} deg)")
    else:
        res = compare(load(r.a), load(r.b), r.tol, r.rotate)
        print("SAME" if res["same"] else "DIFFERENT",
              f"- mean diff {res['mean_diff_deg']:.3f} deg, max {res['max_diff_deg']:.3f} deg"
              + (f", rotated {res['shift_deg']:.0f} deg" if r.rotate else ""))

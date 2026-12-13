"""citymap.py - stylised elevation map for testing the terrain check over a city.

    python -m drone_ids.terrain.citymap demo.npy --center LAT LON [--size 400] [--cell 30]

NOT real elevation data. Flat real-world areas give horizon signatures that cannot tell
places apart. This builds hills (up to ~150 m),
a river-like valley and city blocks (densest at the centre)
so the pipeline has something to see. For real data, convert an SRTM/DEM tile to a
.npy grid of metres and pass it as --terrain-map instead.

Map is north-up: columns run east, rows run south, the centre cell is --center.
"""
import argparse

import numpy as np


def _smooth(rng, n, power):
    """Random field with ~1/f^power spectrum, scaled to unit std."""
    f = np.hypot(*np.meshgrid(np.fft.fftfreq(n), np.fft.rfftfreq(n), indexing="ij"))
    f[0, 0] = 1.0
    spec = (rng.normal(size=f.shape) + 1j * rng.normal(size=f.shape)) / f ** power
    spec[0, 0] = 0
    z = np.fft.irfft2(spec, s=(n, n))
    return z / z.std()


def make_dem(size=400, cell=30.0, seed=7):
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size, 0:size].astype(float)
    z = 8.0 * _smooth(rng, size, 1.6)                                  # gentle relief
    z += 45.0 * np.clip(_smooth(rng, size, 1.9), 0, None) ** 1.3      # hills and ridges, up to ~150 m
    # river-like valley winding north-south, east of centre
    cx = size * 0.62 + 18 * np.sin(yy / size * 5.0) + 8 * np.sin(yy / size * 13.0)
    z -= 12.0 * np.exp(-((xx - cx) / (300.0 / cell)) ** 2)
    # city blocks: ~8x8 cells with 2-cell streets, taller and denser towards the centre
    bx, by = (xx // 10).astype(int), (yy // 10).astype(int)
    inside = ((xx % 10) < 8) & ((yy % 10) < 8)
    h = rng.gamma(2.0, 14.0, size=(size // 10 + 1, size // 10 + 1))
    keep = rng.random(h.shape) < 0.75
    r = np.hypot(xx - size / 2, yy - size / 2) / (size / 2)
    z += (h * keep)[by, bx] * inside * np.clip(1.15 - r, 0, 1) ** 0.7
    return (z - z.min()).astype(np.float32)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("out")
    p.add_argument("--center", type=float, nargs=2, required=True, metavar=("LAT", "LON"))
    p.add_argument("--size", type=int, default=400, help="cells per side")
    p.add_argument("--cell", type=float, default=30.0, help="metres per cell")
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args(argv)
    np.save(a.out, make_dem(a.size, a.cell, a.seed))
    c = a.size // 2
    print(f"saved {a.out}: {a.size}x{a.size} cells of {a.cell:g} m = {a.size * a.cell / 1000:g} km square (stylised, not real elevation)")
    print(f"use with: --terrain-sim-camera --terrain-map {a.out} --terrain-anchor {a.center[0]} {a.center[1]} {c} {c} "
          f"--terrain-cell {a.cell:g} --terrain-radius 150")


if __name__ == "__main__":
    main()

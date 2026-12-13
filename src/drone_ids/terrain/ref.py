"""
Builds the "where the GPS says we are" reference signature inside the IDS.

Two sources for the observed ("camera") signature:
  * a folder of .npz files (what drone_nav writes with --out, or any topo_sig scan), or
  * --terrain-sim-camera: the simulator's true position (SIMSTATE) is scanned on the
    map every few seconds. Lab use only: a real vehicle has no SIMSTATE.
Each observed signature is compared with a scan of the elevation map at the position
the GPS claims, using sig_prob.assess. Results come back as `terrain_signature_check`
events for the monitor.

Needs numpy, so the monitor imports this only when --terrain-map is given.
The map is assumed north-up (columns = east, rows = south) and the anchor ties one
lat/lon to one map cell. Observed signatures must be scanned with the same --cell and
--radius as given here.
"""

import math
import os
import time

import numpy as np

from . import sig_prob, topo_sig

M_PER_DEG = 111320.0


class TerrainRef:
    def __init__(self, map_path, anchor, cell, obs_dir=None, radius=None, maxelev=1000.0, every_s=1.0,
                 sim_camera=False, sim_every_s=5.0):
        self.dem = np.asarray(map_path, float) if not isinstance(map_path, str) else topo_sig.load_map(map_path, maxelev)
        self.lat0, self.lon0, self.x0, self.y0 = anchor      # lat/lon of map cell (x0, y0)
        self.cell, self.radius, self.obs_dir, self.every_s = cell, radius, obs_dir, every_s
        self.sim_camera, self.sim_every_s = sim_camera, sim_every_s
        self.done, self.tries = set(), {}
        self.next_poll = self.next_sim = 0.0
        self.outside_map = 0
        self.checks = 0
        self.last = None

    def cell_of(self, lat, lon):
        x = self.x0 + (lon - self.lon0) * M_PER_DEG * math.cos(math.radians(self.lat0)) / self.cell
        y = self.y0 - (lat - self.lat0) * M_PER_DEG / self.cell
        return x, y

    def latlon_of(self, x, y):
        return (self.lat0 + (self.y0 - y) * self.cell / M_PER_DEG,
                self.lon0 + (x - self.x0) * self.cell / (M_PER_DEG * math.cos(math.radians(self.lat0))))

    def extent(self):
        """Map coverage as [[south, west], [north, east]]: 'full' is the whole map, 'safe' is where a
        full-radius scan stays on the map (outside it the signatures get distorted by the map edge)."""
        h, w = self.dem.shape
        r = min(self.radius or max(h, w), max(h, w))
        lo_x, hi_x, lo_y, hi_y = r, w - 1 - r, r, h - 1 - r
        out = {"full": [list(self.latlon_of(0, h - 1)), list(self.latlon_of(w - 1, 0))]}
        if hi_x > lo_x and hi_y > lo_y:
            out["safe"] = [list(self.latlon_of(lo_x, hi_y)), list(self.latlon_of(hi_x, lo_y))]
        return out

    def probe(self, pos, dist_m, bearing_deg, height):
        """Lab test with no flight: the map as seen from `pos` against the map as seen `dist_m`
        away at `bearing_deg` (0 = north, 90 = east), as if the GPS had been moved that far."""
        b = math.radians(bearing_deg)
        x, y = self.cell_of(*pos)
        obs = topo_sig.scan(self.dem, x, y, self.cell, self.radius, 360, height)
        claimed = self.latlon_of(x + dist_m * math.sin(b) / self.cell, y - dist_m * math.cos(b) / self.cell)
        return self._score(obs, claimed, height, "direct_test")

    def status(self):
        return {"checks": self.checks, "outside_map": self.outside_map,
                "source": "sim_camera" if self.sim_camera else "folder", "extent": self.extent()}

    def _score(self, obs, pos, height, name):
        """Event comparing `obs` with the map at the GPS-claimed position, or None if that is off the map."""
        x, y = self.cell_of(*pos)
        try:
            ref = topo_sig.scan(self.dem, x, y, self.cell, self.radius, len(obs["angles"]), height)
        except ValueError:                        # GPS position is off the map: can't judge
            self.outside_map += 1
            return None
        self.checks += 1
        res = {k: (float(v) if isinstance(v, (np.floating, np.integer)) else v)
               for k, v in sig_prob.assess(obs, ref).items()}
        self.last = {"ts": time.time(), "type": "terrain_signature_check", "obs": name, **res}
        return self.last

    def poll(self, now, pos, height, truth=None):
        """New events since the last poll. pos = (lat, lon) the GPS claims, or None;
        truth = (lat, lon, time) from the simulator, used only in sim-camera mode."""
        events = []
        if self.sim_camera and pos is not None and truth is not None and now >= self.next_sim \
                and now - truth[2] < 3.0:
            self.next_sim = now + self.sim_every_s
            x, y = self.cell_of(truth[0], truth[1])
            try:
                obs = topo_sig.scan(self.dem, x, y, self.cell, self.radius, 360, height)
            except ValueError:
                obs = None
            ev = obs and self._score(obs, pos, height, "sim_camera")
            if ev:
                events.append(ev)
        if not self.obs_dir or now < self.next_poll:
            return events
        self.next_poll = now + self.every_s
        try:
            names = [f for f in os.listdir(self.obs_dir) if f.endswith(".npz") and f not in self.done]
        except OSError:
            return events
        for f in sorted(names):
            if pos is None:                       # no position yet; keep the file for later
                break
            try:
                obs = topo_sig.load(os.path.join(self.obs_dir, f))
            except Exception:                     # half-written file: retry a few times
                self.tries[f] = self.tries.get(f, 0) + 1
                if self.tries[f] >= 3:
                    self.done.add(f)
                continue
            self.done.add(f)
            ev = self._score(obs, pos, height, f)
            if ev:
                events.append(ev)
        return events

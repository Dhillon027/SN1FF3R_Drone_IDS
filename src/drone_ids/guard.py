#!/usr/bin/env python3
"""Onboard command guard for a multirotor. Standard library only. MAVLink 1/2.

    python3 guard.py N23E072.hgt --fc /dev/ttyAMA0:921600 --gcs 14550 [--block] [--obstacles 14570]
    python3 guard.py map.asc     --fc udp:14551           --gcs 14550
    sn1ff3r guard ...            (same thing, from the installed package)
    sn1ff3r gui|run --guard ...  (passive: runs inside the IDS as a subsystem, flag only)

It sits between the ground station (--gcs, UDP) and the flight controller (--fc).
Every telemetry fix updates a point-mass sim on the preloaded terrain; every movement
command is flown in that sim first. Unsafe ones are flagged with the reason (console,
guard.log, STATUSTEXT to the GCS). Default is flag only; --block also drops them.

Terrain: SRTM .hgt, or ESRI ASCII grid .asc in lat/lon degrees. Heights in metres MSL.

Camera: things the map can't know (poles, wires, vehicles, people) arrive as obstacles, from
  * a JSON feed on UDP (--obstacles PORT):
      {"obstacles":[{"az":-5,"el":0,"range":22,"size":0.4,"conf":0.8}]}
      az = degrees right of the nose, el = degrees up, range and size in metres;
      or absolute: {"lat":..,"lon":..,"alt":..,"size":..}  (alt in metres MSL)
  * MAVLink OBSTACLE_DISTANCE (depth camera / lidar on a companion), when run inside the IDS.
Each obstacle is kept for --obs-ttl seconds (refreshed when seen again) and is treated like
terrain in every check: paths, braking distance, velocity commands.
"""
import argparse, json, math, os, re, select, socket, struct, sys, time
from collections import deque
from array import array

# message id: CRC_EXTRA (only the messages we read or write)
CRC = {0: 50, 1: 124, 33: 104, 39: 254, 73: 38, 75: 158, 76: 152, 84: 143, 86: 5, 242: 104, 253: 83}
NODATA = -32768


# ---------- terrain ----------
class Terrain:
    def __init__(self, path):
        if path.lower().endswith(".hgt"):
            m = re.search(r"([NS])(\d\d)([EW])(\d{3})", os.path.basename(path).upper())
            if not m:
                sys.exit(".hgt file must keep its SRTM name, e.g. N23E072.hgt")
            self.z = array("h", open(path, "rb").read())
            if sys.byteorder == "little":
                self.z.byteswap()
            self.w = self.h = math.isqrt(len(self.z))
            self.d = 1 / (self.w - 1)
            self.dx = self.d
            self.west = int(m[4]) * (1 if m[3] == "E" else -1)
            self.north = int(m[2]) * (1 if m[1] == "N" else -1) + 1
        else:
            tok = open(path).read().split()
            hdr = {}
            while tok[0][0].isalpha():
                key = tok.pop(0).lower()
                hdr[key] = float(tok.pop(0))
            self.w, self.h, self.d = int(hdr["ncols"]), int(hdr["nrows"]), hdr["cellsize"]
            nd = hdr.get("nodata_value")
            self.z = array("h", (NODATA if float(v) == nd else math.ceil(float(v)) for v in tok))
            half = self.d / 2
            self.west = hdr["xllcenter"] if "xllcenter" in hdr else hdr["xllcorner"] + half
            south = hdr["yllcenter"] if "yllcenter" in hdr else hdr["yllcorner"] + half
            self.north = south + (self.h - 1) * self.d
            self.dx = self.d
        if len(self.z) != self.w * self.h:
            sys.exit("terrain file size does not match its grid")
        self.off, self.align, self.aligned = 0.0, False, True

    @classmethod
    def from_array(cls, dem, lat0, lon0, x0, y0, cell, align=True):
        """North-up metre grid (rows run south, `cell` metres) whose cell (x0, y0) is at lat0, lon0.
        With `align`, heights are shifted so the ground at home matches home's MSL altitude
        (for relative maps such as the stylised demo; real SRTM data needs no shift)."""
        t = cls.__new__(cls)
        h, w = len(dem), len(dem[0])
        t.z = array("h", (max(-32767, min(32767, round(v))) for row in dem for v in row))
        t.w, t.h = w, h
        t.d = cell / 110540
        t.dx = cell / (111320 * math.cos(math.radians(lat0)))
        t.north, t.west = lat0 + y0 * t.d, lon0 - x0 * t.dx
        t.off, t.align, t.aligned = 0.0, align, not align
        return t

    def top(self, lat, lon, radius):
        """Highest ground within `radius` m (rounded out to whole cells). None = unknown."""
        r = (self.north - lat) / self.d
        c = (lon - self.west) / self.dx
        ry = radius / (110540 * self.d)
        rx = radius / (111320 * math.cos(math.radians(lat)) * self.dx)
        r0, r1, c0, c1 = math.floor(r - ry), math.ceil(r + ry), math.floor(c - rx), math.ceil(c + rx)
        if r0 < 0 or c0 < 0 or r1 >= self.h or c1 >= self.w:
            return None
        best = NODATA
        for y in range(r0, r1 + 1):
            row = self.z[y * self.w + c0: y * self.w + c1 + 1]
            if NODATA in row:
                return None
            best = max(best, max(row))
        return best + self.off


# ---------- geometry (points are (lat, lon, alt_msl)) ----------
def offset(p, north, east, up=0.0):
    return (p[0] + north / 110540, p[1] + east / (111320 * math.cos(math.radians(p[0]))), p[2] + up)


def vector(a, b):
    """north, east, up in metres from a to b."""
    return ((b[0] - a[0]) * 110540, (b[1] - a[1]) * 111320 * math.cos(math.radians(a[0])), b[2] - a[2])


def dist(a, b):
    return math.hypot(*vector(a, b)[:2])


# ---------- simulation and limits ----------
class Guard:
    def __init__(self, terrain, c):
        self.t, self.c = terrain, c
        self.pos = self.home = None
        self.vel, self.hdg, self.batt, self.armed, self.seen = (0, 0, 0), 0.0, None, False, 0.0
        self.mission = {}  # seq -> position after that item
        self.obs = []      # camera obstacles: {lat, lon, alt, r, col, t}
        self.last_state, self.state_kind = 0.0, None

    def agl(self, p):
        top = self.t.top(p[0], p[1], self.c.margin)
        return None if top is None else p[2] - top

    def point_reason(self, p):
        a = self.agl(p)
        if a is None:
            return "outside the preloaded terrain map"
        if a < self.c.clear:
            return f"terrain clearance {a:.1f} m, minimum {self.c.clear:.0f} m"
        if a > self.c.ceiling:
            return f"height {a:.0f} m above ground, ceiling {self.c.ceiling:.0f} m"
        if self.home and dist(self.home, p) > self.c.radius:
            return f"{dist(self.home, p):.0f} m from home, geofence {self.c.radius:.0f} m"
        if self.obs:
            return self.obstacle_reason(p)

    # ---------- camera obstacles ----------
    def obstacle_reason(self, p):
        pad = self.c.obs_pad
        for o in self.obs:
            dn, de, dz = vector(p, (o["lat"], o["lon"], o["alt"]))
            lim = o["r"] + pad
            if abs(dn) < lim and abs(de) < lim and math.hypot(dn, de) < lim:
                up = -dz                              # height of p above the obstacle's centre
                if (up < lim) if o["col"] else (abs(up) < lim):
                    w = "pole or wall" if o["col"] else "object"
                    return f"camera obstacle in the way ({w}, about {2 * o['r']:.1f} m wide)"

    def add_obstacle(self, lat, lon, alt, r, col=False, now=None):
        now = now or time.time()
        r = max(r, self.c.obs_min)
        for o in self.obs:                            # same thing seen again: refresh, don't duplicate
            if abs(o["alt"] - alt) < 2 and dist((o["lat"], o["lon"], 0), (lat, lon, 0)) < max(2.0, r):
                o.update(t=now, r=max(o["r"] * 0.8, r), col=o["col"] or col)
                return o
        o = {"lat": lat, "lon": lon, "alt": alt, "r": r, "col": col, "t": now}
        self.obs.append(o)
        del self.obs[:-64]
        return o

    def prune(self, now):
        if self.obs:
            self.obs = [o for o in self.obs if now - o["t"] < self.c.obs_ttl]

    def see(self, az, el, rng, size=0.0, col=False, now=None):
        """An object `rng` m away, `az` deg right of the nose, `el` deg up; False if it can't be placed."""
        if not self.ready() or not all(map(math.isfinite, (az, el, rng, size))) or not 0.3 <= rng <= 300:
            return False
        b, e = self.hdg + math.radians(az), math.radians(el)
        flat = rng * math.cos(e)
        p = offset(self.pos, flat * math.cos(b), flat * math.sin(b), rng * math.sin(e))
        self.add_obstacle(*p, max(0.0, min(size, 50.0)) / 2, col, now)
        return True

    def camera(self, obj, now=None):
        """Apply one camera report (see the module docstring); returns how many obstacles were used."""
        n = 0
        for o in (obj.get("obstacles") if isinstance(obj, dict) else None) or []:
            try:
                if float(o.get("conf", 1.0)) < self.c.obs_conf:
                    continue
                size, col = float(o.get("size", 0.0)), bool(o.get("column", False))
                if "lat" in o:
                    lat, lon, alt = float(o["lat"]), float(o["lon"]), float(o["alt"])
                    if all(map(math.isfinite, (lat, lon, alt, size))) and -90 < lat < 90:
                        self.add_obstacle(lat, lon, alt, max(0.0, min(size, 50.0)) / 2, col, now)
                        n += 1
                else:
                    n += self.see(float(o["az"]), float(o.get("el", 0.0)), float(o["range"]), size, col, now)
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        return n

    def distances(self, d, now=None):
        """MAVLink OBSTACLE_DISTANCE (decoded dict): one range per bearing step, cm; unusable = max+1/65535."""
        if not self.ready():
            return 0
        inc = d.get("increment_f") or d.get("increment") or 5
        mx, mn = d.get("max_distance", 0) / 100, d.get("min_distance", 0) / 100
        base = math.radians(d.get("angle_offset", 0.0))
        body = d.get("frame") == 12                  # MAV_FRAME_BODY_FRD: bearing from the nose, else from north
        n = 0
        for i, cm in enumerate(d.get("distances", ())):
            r = cm / 100
            if cm == 65535 or r <= max(mn, 0.3) or r > mx:
                continue
            b = base + math.radians(i * inc) + (self.hdg if body else 0.0)
            p = offset(self.pos, r * math.cos(b), r * math.sin(b))
            self.add_obstacle(*p, max(0.0, r * math.tan(math.radians(inc) / 2)), False, now)
            n += 1
        return n

    def fly(self, a, b, escape=True):
        """Fly the straight line a->b in the sim; first violation or None."""
        d = vector(a, b)
        n = max(1, math.ceil(math.hypot(*d) / self.c.step))
        if n > 20000:
            return f"target is {math.hypot(*d) / 1000:.0f} km away"
        start = self.agl(a)
        for i in range(1, n + 1):
            p = offset(a, *(v * i / n for v in d))
            why = self.point_reason(p)
            if why:
                # climbing out from the ground or from a low spot is not a violation
                h = self.agl(p)
                if (escape and why.startswith("terrain") and start is not None and start < self.c.clear
                        and h >= start - 0.5 and dist(a, p) <= self.c.margin):
                    continue
                return f"{why} (at {p[0]:.6f},{p[1]:.6f}, {math.hypot(*d) * i / n:.0f} m along path)"

    def brake_point(self):
        """Where the drone ends up if it brakes now (0.5 s reaction + deceleration)."""
        vn, ve, vu = self.vel
        t = 0.5 + math.hypot(vn, ve) / (2 * self.c.accel)
        return offset(self.pos, vn * t, ve * t, vu * (0.5 + abs(vu) / (2 * self.c.accel)))

    def battery(self, a, b):
        if self.batt is None or not self.home:
            return None
        secs = sum(max(math.hypot(*v[:2]) / self.c.speed, abs(v[2]) / self.c.climb)
                   for v in (vector(a, b), vector(b, self.home)))
        need = secs / (self.c.endurance * 60) * 100 + self.c.reserve
        if need > self.batt:
            return f"battery {self.batt}% but going there and home needs {need:.0f}% incl. reserve"

    def goto(self, target, start=None):
        """Check a move to `target` from `start` (default: the drone, with its momentum)."""
        if not all(map(math.isfinite, target)):
            return "target contains invalid numbers"
        if start is None:
            brake = self.brake_point()
            if dist(self.pos, brake) > 1:
                why = self.fly(self.pos, brake)
                if why:
                    return "cannot stop in time: " + why
            start = self.pos
        return self.fly(start, target) or self.battery(start, target)

    def altitude(self, frame, z, lat, lon):
        """MAVLink frame + z -> metres MSL."""
        if frame in (0, 5):
            return z
        if frame in (3, 6):
            return self.home[2] + z
        if frame in (10, 11):
            ground = self.t.top(lat, lon, 0)
            return math.nan if ground is None else ground + z

    def land(self, p):
        top, low = self.t.top(p[0], p[1], self.c.margin), self.t.top(p[0], p[1], 0)
        if top is None:
            return "landing site is outside the preloaded terrain map"
        slope = math.degrees(math.atan2(top - low, self.c.margin))
        if slope > self.c.slope:
            return f"landing site slope about {slope:.0f} deg, limit {self.c.slope:.0f} deg"

    def rtl(self):
        z = max(self.pos[2], self.home[2] + self.c.rtl_alt)
        up, over = (*self.pos[:2], z), (*self.home[:2], z)
        why = self.fly(self.pos, up) or self.fly(up, over, escape=False) or self.land(self.home)
        return why and "return-to-home path unsafe: " + why

    def velocity(self, vn, ve, vu):
        if not all(map(math.isfinite, (vn, ve, vu))):
            return "velocity contains invalid numbers"
        if math.hypot(vn, ve) > self.c.speed:
            return f"speed {math.hypot(vn, ve):.1f} m/s, limit {self.c.speed:.1f} m/s"
        if abs(vu) > self.c.climb:
            return f"vertical speed {abs(vu):.1f} m/s, limit {self.c.climb:.1f} m/s"
        if not (vn or ve or vu):
            return None
        t = self.c.look + math.hypot(vn, ve) / (2 * self.c.accel)
        return self.fly(self.pos, offset(self.pos, vn * t, ve * t, vu * t))

    # ---------- command decoding ----------
    def command(self, mid, pl):
        """Return (name, reason) for a movement command, reason None if safe; else None."""
        if mid == 76:
            *p, cmd, _, _, _ = struct.unpack("<7fHBBB", pl[:33])
            lat, lon, z, frame, seq = p[4], p[5], p[6], 3, 0
        elif mid == 75:
            *p, x, y, z, cmd, _, _, frame, _, _ = struct.unpack("<4fiifHBBBBB", pl[:35])
            lat, lon, seq = x / 1e7, y / 1e7, 0
        elif mid in (39, 73):
            fmt = "<4f" + ("ff" if mid == 39 else "ii") + "fHHBBBBB"
            *p, x, y, z, seq, cmd, _, _, frame, _, _ = struct.unpack(fmt, pl[:37])
            lat, lon = (x, y) if mid == 39 else (x / 1e7, y / 1e7)
        elif mid in (84, 86):
            return self.setpoint(mid, pl)
        else:
            return None
        return self.judge(mid in (39, 73), cmd, p, lat, lon, z, frame, seq)

    def command_msg(self, mtype, d):
        """Same as command(), for a decoded pymavlink message dict (used inside the IDS)."""
        if mtype == "COMMAND_LONG":
            p = [d[f"param{i}"] for i in range(1, 8)]
            return self.judge(False, d["command"], p, p[4], p[5], p[6], 3, 0)
        if mtype == "COMMAND_INT":
            p = [d[f"param{i}"] for i in range(1, 5)]
            return self.judge(False, d["command"], p, d["x"] / 1e7, d["y"] / 1e7, d["z"], d["frame"], 0)
        if mtype in ("MISSION_ITEM", "MISSION_ITEM_INT"):
            p, k = [d[f"param{i}"] for i in range(1, 5)], (1 if mtype == "MISSION_ITEM" else 1e7)
            return self.judge(True, d["command"], p, d["x"] / k, d["y"] / k, d["z"], d["frame"], d["seq"])
        if mtype == "SET_POSITION_TARGET_LOCAL_NED":
            return self.setpoint_values(84, d["x"], d["y"], d["z"], d["vx"], d["vy"], d["vz"],
                                        d["type_mask"], d["coordinate_frame"])
        if mtype == "SET_POSITION_TARGET_GLOBAL_INT":
            return self.setpoint_values(86, d["lat_int"], d["lon_int"], d["alt"], d["vx"], d["vy"], d["vz"],
                                        d["type_mask"], d["coordinate_frame"])
        return None

    def judge(self, item, cmd, p, lat, lon, z, frame, seq):
        names = {16: "WAYPOINT", 20: "RTL", 21: "LAND", 22: "TAKEOFF", 178: "CHANGE_SPEED",
                 185: "FLIGHT_TERMINATION", 192: "REPOSITION", 400: "ARM/DISARM"}
        if cmd not in names:
            return None
        name = names[cmd] + (f" (mission item {seq})" if item else "")
        if cmd == 400:
            flying = self.pos is None or (self.armed and (self.agl(self.pos) or 99) > 2)
            return name, "disarm while airborne would drop the drone" if p[0] == 0 and flying else None
        if cmd == 185:
            return name, "flight termination stops the motors" if p[0] > 0.5 else None
        if cmd == 178:
            return name, (f"speed {p[1]:.1f} m/s, limit {self.c.speed:.1f} m/s" if p[1] > self.c.speed else None)
        if not self.ready():
            return name, "cannot verify: no fresh position fix from the drone"

        prev = None  # None = start from the drone itself
        if item:
            prev = self.mission.get(seq - 1, self.home if not self.armed else self.pos)
        here = prev or self.pos
        if cmd == 20:
            return name, self.rtl()
        if not math.isfinite(lat) or not math.isfinite(lon) or (lat == 0 and lon == 0):
            lat, lon = here[:2]
        alt = here[2] if not math.isfinite(z) else self.altitude(frame, z, lat, lon)
        if cmd == 21:
            site = (lat, lon, here[2])
            why = (dist(here, site) > 1 and self.goto(site, prev)) or self.land(site)
            if item:
                self.mission[seq] = site
            return name, why or None
        if alt is None:
            return name, f"cannot verify: unsupported altitude frame {frame}"
        target = (lat, lon, alt)
        if item:
            if seq == 0 and cmd == 16 and (self.agl(target) or 99) < 2:
                return None  # ArduPilot stores home as item 0
            self.mission[seq] = target
        if cmd == 22:
            return name, self.goto((*here[:2], alt), prev)
        return name, self.goto(target, prev)

    def setpoint(self, mid, pl):
        f = struct.unpack("<I" + ("iif" if mid == 86 else "fff") + "8fHBBB", pl[:53])
        return self.setpoint_values(mid, *f[1:7], f[12], f[15])

    def setpoint_values(self, mid, x, y, z, vx, vy, vz, mask, frame):
        name = "SET_POSITION_TARGET"
        if not self.ready():
            return name, "cannot verify: no fresh position fix from the drone"
        use_pos, use_vel = mask & 7 != 7, mask & 56 != 56
        c, s = math.cos(self.hdg), math.sin(self.hdg)
        body = mid == 84 and frame in (8, 9)
        why = None
        if use_pos:
            if mid == 86:
                lat, lon = x / 1e7, y / 1e7
                alt = self.altitude(frame, z, lat, lon)
                target = None if alt is None else (lat, lon, alt)
            elif frame == 1:  # local NED, origin taken as home
                target = offset(self.home, x, y, -z)
            elif frame in (7, 9):  # offset from the drone
                target = offset(self.pos, *((x * c - y * s, x * s + y * c) if body else (x, y)), -z)
            else:
                target = None
            why = f"cannot verify: unsupported frame {frame}" if target is None else self.goto(target)
        if use_vel and not why:
            if body:
                vx, vy = vx * c - vy * s, vx * s + vy * c
            why = self.velocity(vx, vy, -vz)
        return (name, why) if use_pos or use_vel else None

    # ---------- telemetry ----------
    def ready(self):
        return self.pos is not None and time.time() - self.seen < 2

    def telemetry(self, mid, pl):
        if mid == 33:
            _, lat, lon, alt, rel, vx, vy, vz, hdg = struct.unpack("<IiiiihhhH", pl[:28])
            self.fix(lat, lon, alt, rel, vx, vy, vz, hdg)
        elif mid == 242:
            self.set_home(*struct.unpack("<iii", pl[:12]))
        elif mid == 1:
            self.set_battery(struct.unpack("<b", pl[30:31])[0])
        elif mid == 0:
            self.armed = bool(pl[6] & 128)

    def telemetry_msg(self, mtype, d):
        """Same as telemetry(), for a decoded message dict from the drone."""
        if mtype == "GLOBAL_POSITION_INT":
            self.fix(d["lat"], d["lon"], d["alt"], d["relative_alt"], d.get("vx", 0), d.get("vy", 0), d.get("vz", 0),
                     d.get("hdg", 65535))
        elif mtype == "HOME_POSITION":
            self.set_home(d["latitude"], d["longitude"], d["altitude"])
        elif mtype == "SYS_STATUS":
            self.set_battery(d["battery_remaining"])
        elif mtype == "HEARTBEAT":
            self.armed = bool(d["base_mode"] & 128)

    def fix(self, lat, lon, alt, rel, vx, vy, vz, hdg):
        if lat == 0 and lon == 0:
            return
        self.pos = (lat / 1e7, lon / 1e7, alt / 1000)
        self.vel, self.seen = (vx / 100, vy / 100, -vz / 100), time.time()
        if hdg != 65535:
            self.hdg = math.radians(hdg / 100)
        if not self.home:
            self.set_home(lat, lon, alt - rel)

    def set_home(self, lat, lon, alt):
        self.home = (lat / 1e7, lon / 1e7, alt / 1000)
        t = self.t
        if t.align and not t.aligned:          # relative demo map: make the ground at home match home's altitude
            ground = t.top(self.home[0], self.home[1], 0)
            if ground is not None:
                t.off, t.aligned = self.home[2] - ground, True

    def set_battery(self, pct):
        self.batt = pct if pct >= 0 else None

    def watch(self, now):
        """Is the drone itself heading into trouble? Call often; returns (kind, reason) once per new kind."""
        if not self.ready() or now - self.last_state < 0.5:
            return None
        self.last_state = now
        self.prune(now)
        why = None
        if self.armed and (self.agl(self.pos) is None or self.agl(self.pos) > 2):
            brake = self.brake_point()
            why = self.fly(self.pos, brake) if dist(self.pos, brake) > 1 else self.point_reason(self.pos)
            vn, ve, vu = self.vel
            if not why and self.obs and math.hypot(vn, ve) > 0.5:      # unmapped objects: look a few seconds ahead
                t = self.c.look + math.hypot(vn, ve) / (2 * self.c.accel)
                why = self.fly(self.pos, offset(self.pos, vn * t, ve * t, vu * t))
                why = why and "ahead on the current path: " + why
        kind = why and why.split()[0]
        new = (kind, why) if why and kind != self.state_kind else None
        self.state_kind = kind
        return new

    def limits(self):
        """Current boundary conditions at the drone's position."""
        top = self.t.top(*self.pos[:2], self.c.margin)
        if top is None:
            return "outside terrain map"
        vn, ve = self.vel[:2]
        track = math.atan2(ve, vn) if math.hypot(vn, ve) > 0.5 else self.hdg
        free = 0
        while free < 300 and not self.point_reason(
                offset(self.pos, (free + 10) * math.cos(track), (free + 10) * math.sin(track))):
            free += 10
        vmax = min(self.c.speed, math.sqrt(2 * self.c.accel * free))
        out = (f"alt {top + self.c.clear:.0f}..{top + self.c.ceiling:.0f} m MSL (now {self.pos[2]:.0f}), "
               f"clear ahead {free}{'+' if free >= 300 else ''} m, max speed ahead {vmax:.1f} m/s")
        if self.obs:
            out += f", {len(self.obs)} camera obstacle{'s' if len(self.obs) != 1 else ''} tracked"
        if self.batt is not None:
            rng = max(0, self.batt - self.c.reserve) / 100 * self.c.endurance * 60 * self.c.speed
            out += f", range left {rng:.0f} m"
        return out


# ---------- MAVLink framing ----------
def x25(data):
    crc = 0xFFFF
    for b in data:
        t = (b ^ crc) & 0xFF
        t = (t ^ (t << 4)) & 0xFF
        crc = ((crc >> 8) ^ (t << 8) ^ (t << 3) ^ (t >> 4)) & 0xFFFF
    return crc


def frames(buf):
    """Split bytes into (raw, msg_id, sysid, payload) chunks plus the unfinished tail.
    Non-MAVLink bytes and unread messages come out with msg_id None, to be passed through."""
    out, i, junk = [], 0, 0
    while i < len(buf):
        v2 = buf[i] == 0xFD
        if not v2 and buf[i] != 0xFE:
            i += 1
            continue
        hl = 10 if v2 else 6
        if len(buf) - i < hl:
            break
        end = hl + buf[i + 1] + 2 + (13 if v2 and buf[i + 2] & 1 else 0)
        if len(buf) - i < end:
            break
        raw = bytes(buf[i:i + end])
        mid = int.from_bytes(raw[7:10], "little") if v2 else raw[5]
        body = hl + raw[1]
        if mid in CRC:
            if x25(raw[1:body] + bytes([CRC[mid]])) != int.from_bytes(raw[body:body + 2], "little"):
                i += 1  # corrupt or false start marker
                continue
        if i > junk:
            out.append((bytes(buf[junk:i]), None, 0, b""))
        out.append((raw, mid if mid in CRC else None, raw[5] if v2 else raw[3],
                    raw[hl:body].ljust(64, b"\0")))  # v2 trims trailing zeros
        i += end
        junk = i
    if i > junk:
        out.append((bytes(buf[junk:i]), None, 0, b""))
    return out, buf[i:]


def pack(mid, payload, sysid=1, compid=191, seq=0):
    head = bytes([len(payload), 0, 0, seq & 255, sysid, compid]) + mid.to_bytes(3, "little")
    return b"\xfd" + head + payload + x25(head + payload + bytes([CRC[mid]])).to_bytes(2, "little")


# ---------- links ----------
class Udp:
    def __init__(self, port, host="0.0.0.0"):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((host, port))
        self.peer = None
        self.fileno = self.s.fileno

    def read(self):
        data, self.peer = self.s.recvfrom(4096)
        return data

    def write(self, data):
        if self.peer and data:
            self.s.sendto(data, self.peer)


class Serial:
    def __init__(self, spec):
        import termios, tty
        dev, _, baud = spec.partition(":")
        self.fd = os.open(dev, os.O_RDWR | os.O_NOCTTY)
        tty.setraw(self.fd)
        a = termios.tcgetattr(self.fd)
        a[4] = a[5] = getattr(termios, f"B{baud or 57600}")
        termios.tcsetattr(self.fd, termios.TCSANOW, a)

    def fileno(self):
        return self.fd

    def read(self):
        return os.read(self.fd, 4096)

    def write(self, data):
        while data:
            data = data[os.write(self.fd, data):]


PARAMS = [
    ("clear", 15, "min height above terrain, m"), ("ceiling", 120, "max height above ground, m"),
    ("margin", 10, "horizontal safety radius, m"), ("radius", 2000, "geofence radius from home, m"),
    ("speed", 10, "max horizontal speed, m/s"), ("climb", 3, "max vertical speed, m/s"),
    ("accel", 2.5, "braking deceleration, m/s^2"), ("look", 5, "velocity command look-ahead, s"),
    ("endurance", 20, "flight time on a full battery, min"), ("reserve", 25, "battery reserve, percent"),
    ("slope", 10, "max landing slope, deg"), ("rtl-alt", 30, "autopilot RTL height above home, m"),
    ("step", 5, "sim step along a path, m"), ("report", 5, "seconds between boundary reports"),
    ("obs-ttl", 120, "seconds a camera obstacle is remembered (refreshed when seen again)"),
    ("obs-pad", 3, "extra clearance around camera obstacles, m"),
    ("obs-min", 0.3, "smallest obstacle radius assumed, m (thin poles and wires)"),
    ("obs-conf", 0.4, "ignore camera detections below this confidence")]


def defaults(**over):
    """Settings object with every limit at its default; `over` uses the names above with _ for -."""
    c = argparse.Namespace(**{n.replace("-", "_"): v for n, v, _ in PARAMS})
    for k, v in over.items():
        if not hasattr(c, k):
            raise ValueError(f"unknown guard setting {k!r}")
        setattr(c, k, type(getattr(c, k))(v))
    return c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("terrain")
    ap.add_argument("--fc", required=True, help="/dev/tty..[:baud] or udp:PORT (flight controller sends here)")
    ap.add_argument("--gcs", type=int, default=14550, help="UDP port the ground station sends to")
    ap.add_argument("--block", action="store_true", help="drop flagged commands instead of only flagging")
    ap.add_argument("--obstacles", type=int, default=None, metavar="PORT",
                    help="UDP port (127.0.0.1) where the camera pipeline sends JSON obstacle reports")
    ap.add_argument("--log", default="guard.log")
    for name, val, text in PARAMS:
        ap.add_argument("--" + name, type=float, default=val, help=f"{text} [{val}]")
    c = ap.parse_args(argv)

    g = Guard(Terrain(c.terrain), c)
    fc = Udp(int(c.fc[4:])) if c.fc.startswith("udp:") else Serial(c.fc)
    gcs = Udp(c.gcs)
    cam = Udp(c.obstacles, "127.0.0.1") if c.obstacles else None
    links = [fc, gcs] + ([cam] if cam else [])
    log = open(c.log, "a", buffering=1)
    tails = {fc: b"", gcs: b""}
    last_report = seq = 0
    sysid = 1

    def flag(kind, reason, severity=4):
        nonlocal seq
        print(f"FLAG {kind}: {reason}", flush=True)
        log.write(json.dumps({"t": round(time.time(), 1), "flag": kind, "reason": reason}) + "\n")
        text = f"GUARD {kind}: {reason}".encode()[:150]
        for k in range(0, len(text), 50):  # STATUSTEXT holds 50 chars
            seq += 1
            gcs.write(pack(253, bytes([severity]) + text[k:k + 50].ljust(50, b"\0"), sysid, seq=seq))

    print(f"guard up: {g.t.w}x{g.t.h} terrain, {'BLOCK' if c.block else 'flag only'}"
          + (f", camera obstacles on udp 127.0.0.1:{c.obstacles}" if cam else ""), flush=True)
    while True:
        for link in select.select(links, [], [], 1)[0]:
            if link is cam:
                try:
                    g.camera(json.loads(link.read()))
                except ValueError:
                    pass
                continue
            got, tails[link] = frames(tails[link] + link.read())
            forward = []
            for raw, mid, sid, pl in got:
                keep = True
                if mid is not None:
                    try:
                        if link is fc:
                            if mid != 0 or raw[6 if raw[0] == 0xFD else 4] == 1:  # autopilot heartbeat only
                                g.telemetry(mid, pl)
                                sysid = sid
                        else:
                            res = g.command(mid, pl)
                            if res and res[1]:
                                keep = not c.block
                                flag(res[0] + (" BLOCKED" if c.block else ""), res[1])
                    except Exception as e:  # never let one bad message kill the link
                        if link is gcs:
                            keep = not c.block
                            flag("UNCHECKED", f"{type(e).__name__}: {e}")
                if keep:
                    forward.append(raw)
            (gcs if link is fc else fc).write(b"".join(forward))

        now = time.time()
        new = g.watch(now)
        if new:  # report once per kind of violation
            flag("STATE", new[1], 2)
        if g.ready() and now - last_report >= c.report:
            last_report = now
            print("LIMITS", g.limits(), flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass

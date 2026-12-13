"""
Flight plan for ArduPilot SITL: upload a mission, arm, take off and let AUTO fly it.

Simulator only. It refuses to run unless the link answers for SITL's own
SIM_SPEEDUP parameter, so it can't be pointed at a real aircraft by mistake.
It returns once the mission is running; the flight itself is watched from the
IDS's normal telemetry, and `abort()` sends the drone home (RTL).
"""

import math
import time
from typing import Callable, Dict, List, Optional

from pymavlink import mavutil

from .attack_injectors import Log, _drain, set_param

M_PER_DEG = 111320.0
NAV_WAYPOINT, NAV_RTL, NAV_TAKEOFF = 16, 20, 22
FRAME_GLOBAL, FRAME_REL_ALT = 0, 6
ARM_FORCE_MAGIC = 21196          # makes ArduPilot skip pre-arm checks; fine for SITL only
MAX_WAYPOINTS = 25


def is_sitl(master, timeout: float = 4.0) -> bool:
    _drain(master)
    for _ in range(3):
        master.mav.param_request_read_send(master.target_system, master.target_component, b"SIM_SPEEDUP", -1)
        end = time.time() + timeout / 3
        while time.time() < end:
            m = master.recv_match(type="PARAM_VALUE", blocking=True, timeout=0.3)
            if m is not None and m.param_id.rstrip("\x00") == "SIM_SPEEDUP":
                return True
    return False


def demo_route(lat: float, lon: float, alt: float = 40.0, size_m: float = 500.0) -> List[Dict[str, float]]:
    """A rectangle about `size_m` across, starting north-east of (lat, lon)."""
    dlat = 1.0 / M_PER_DEG
    dlon = 1.0 / (M_PER_DEG * math.cos(math.radians(lat)))
    pts = [(0.6, 0.0), (0.6, 1.0), (-0.4, 1.0), (-0.4, 0.0)]      # (north, east) in units of size_m
    return [{"lat": lat + n * size_m * dlat, "lon": lon + e * size_m * dlon, "alt": alt} for n, e in pts]


def _item(master, seq, frame, cmd, lat, lon, alt, p1=0.0):
    master.mav.mission_item_int_send(master.target_system, master.target_component, seq, frame, cmd,
                                     0, 1, p1, 0, 0, 0, int(lat * 1e7), int(lon * 1e7), float(alt))


def upload_mission(master, wps: List[Dict[str, float]], takeoff_alt: float, log: Log) -> None:
    if not 1 <= len(wps) <= MAX_WAYPOINTS:
        raise ValueError(f"a flight plan needs 1 to {MAX_WAYPOINTS} waypoints")
    first = wps[0]
    items = [(FRAME_GLOBAL, NAV_WAYPOINT, first["lat"], first["lon"], 0.0)]            # slot 0 is home
    items.append((FRAME_REL_ALT, NAV_TAKEOFF, first["lat"], first["lon"], takeoff_alt))
    items += [(FRAME_REL_ALT, NAV_WAYPOINT, w["lat"], w["lon"], w["alt"]) for w in wps]
    items.append((FRAME_REL_ALT, NAV_RTL, 0.0, 0.0, 0.0))
    _drain(master)
    master.mav.mission_clear_all_send(master.target_system, master.target_component)
    time.sleep(0.3)
    master.mav.mission_count_send(master.target_system, master.target_component, len(items))
    deadline = time.time() + 15
    while time.time() < deadline:
        m = master.recv_match(type=["MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK"], blocking=True, timeout=1.0)
        if m is None:
            continue
        if m.get_type() == "MISSION_ACK":
            if m.type == 0:
                log(f"[flight] plan uploaded: takeoff to {takeoff_alt:g} m, {len(wps)} waypoints, then return home")
                return
            raise RuntimeError(f"the drone rejected the flight plan (MISSION_ACK type {m.type})")
        if m.seq < len(items):
            _item(master, m.seq, *items[m.seq])
    raise TimeoutError("the drone did not accept the flight plan in time")


def _mode(master, name: str) -> None:
    master.set_mode_apm(name)


def _heartbeat(master, timeout=1.0):
    return master.recv_match(type="HEARTBEAT", blocking=True, timeout=timeout)


def start(master, wps: List[Dict[str, float]], takeoff_alt: float = 40.0, speed_mps: float = 8.0,
          log: Log = print, stop: Optional[Callable[[], bool]] = None) -> None:
    if not is_sitl(master):
        raise RuntimeError("This link doesn't look like SITL (no SIM_SPEEDUP parameter), so the flight "
                           "controls are disabled. They are for the simulator only.")
    set_param(master, "WPNAV_SPEED", speed_mps * 100.0)
    # SIMSTATE carries the simulator's true position, which the terrain test's simulated camera uses
    master.mav.command_long_send(master.target_system, master.target_component, 511, 0, 164, 200000, 0, 0, 0, 0, 0)
    upload_mission(master, wps, takeoff_alt, log)

    _mode(master, "GUIDED")
    t0, last_try, forced = time.time(), 0.0, False
    while True:
        hb = _heartbeat(master)
        if hb is not None and hb.get_srcSystem() == master.target_system and hb.base_mode & 128:
            break
        if stop and stop():
            raise RuntimeError("stopped before take-off")
        now = time.time()
        if now - t0 > 60:
            raise TimeoutError("the drone would not arm within 60 s (check the MAVProxy console for pre-arm messages)")
        if now - last_try >= 4.0:
            last_try = now
            if now - t0 > 20 and not forced:
                forced = True
                log("[flight] normal arming is blocked; forcing it (simulator only)")
            master.mav.command_long_send(master.target_system, master.target_component, 400, 0, 1,
                                         ARM_FORCE_MAGIC if forced else 0, 0, 0, 0, 0, 0)
    log("[flight] armed")
    _mode(master, "AUTO")
    t1 = time.time()
    while time.time() - t1 < 10:
        hb = _heartbeat(master)
        if hb is not None and hb.get_srcSystem() == master.target_system \
                and mavutil.mode_string_v10(hb) == "AUTO":
            master.mav.command_long_send(master.target_system, master.target_component, 300, 0, 0, 0, 0, 0, 0, 0, 0)
            log("[flight] mission started, taking off")
            return
    raise TimeoutError("the drone did not switch to AUTO")


def abort(master, log: Log = print) -> None:
    _mode(master, "RTL")
    log("[flight] return-to-launch requested")

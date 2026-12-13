"""
Safety guard flag, judged here: the guard (guard.py) reports a command or a flight
path that breaks the safety envelope (terrain, ceiling, geofence, battery, camera obstacles),
or any command that arrives from a sender who isn't authorised (a command-injection attempt).
Part of the guard subsystem, not a message detector. Importance comes from what kind of
flag it is, never from anything the sender attached.
"""

from ..config import DetectorConfig

_DEFAULT = DetectorConfig()


def check_guard(msg, features, config: DetectorConfig = _DEFAULT):
    if msg.get("mavpackettype") != "GUARD_FLAG":
        return False, 0.0, None
    kind, why = msg.get("kind", "?"), msg.get("reason", "")
    if kind == "UNTRUSTED":
        return True, 0.85, f"Untrusted command: {why}"
    if kind in ("STATE", "AHEAD"):
        return True, 0.8, f"Drone is heading into trouble: {why}"
    return True, 0.7, f"Unsafe command {kind}: {why}"

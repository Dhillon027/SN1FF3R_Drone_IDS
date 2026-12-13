"""
The live detection loop: receive -> features -> detectors -> alert log -> black box.

`sn1ff3r run` drives it in the foreground; `sn1ff3r gui` runs it on a
background thread and reads `snapshot()` for the live view. Read timeouts
still run the detectors, so a silent (jammed) link is noticed.
"""

import errno
import queue
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, List, Optional

from .config import DetectorConfig
from .features.feature_extractor import FeatureExtractor, MAV_AUTOPILOT_INVALID
from .engine.ids_engine import IDSEngine
from .alerting.logger import SecureLogger
from .alerting.black_box import BlackBoxRecorder

from .detectors.gps_spoof_detector import check_gps_spoof
from .detectors.gps_jamming_detector import check_gps_jamming
from .detectors.dos_detector import check_dos
from .detectors.command_injection_detector import check_command_injection
from .detectors.telemetry_manipulation_detector import check_telemetry_consistency
from .detectors.terrain_mismatch_detector import check_terrain_mismatch
from .detectors.guard_detector import check_guard
from .detectors.command_injection_detector import COMMAND_TYPES

DETECTORS = [
    check_gps_spoof,
    check_gps_jamming,
    check_dos,
    check_command_injection,
    check_telemetry_consistency,
]  # the parameter integrity check runs on demand: see params.py

# Subsystems are not detectors: they bring their own data (a terrain map, a safety model) and
# report through the same alert path. Detectors judge the messages on the link.
SUBSYSTEMS = {check_terrain_mismatch: "terrain", check_guard: "guard"}
SUBSYSTEM_NAMES = {fn.__name__: name for fn, name in SUBSYSTEMS.items()}

# Message types each detector needs; None = it looks at every message. Used for the "no data" state.
DETECTOR_INPUTS = {
    "check_gps_spoof": ("GPS_RAW_INT", "GLOBAL_POSITION_INT"),
    "check_gps_jamming": ("GPS_RAW_INT",),
    "check_dos": None,
    "check_command_injection": None,
    "check_telemetry_consistency": ("GLOBAL_POSITION_INT", "VFR_HUD"),
}
GUARD_COMMANDS = {"COMMAND_LONG", "COMMAND_INT", "MISSION_ITEM", "MISSION_ITEM_INT",
                  "SET_POSITION_TARGET_LOCAL_NED", "SET_POSITION_TARGET_GLOBAL_INT"}
COMMANDS_SEEN = set(COMMAND_TYPES) | GUARD_COMMANDS   # everything a command-injection attack could send
ACTIVE_S = 30.0      # a check that alerted this recently shows as "alerting"

GCS_NAMES = {
    "check_gps_spoof": "GPS spoofing",
    "check_gps_jamming": "GPS jamming",
    "check_dos": "link jamming/flood",
    "check_command_injection": "command injection",
    "check_telemetry_consistency": "telemetry tampering",
    "check_terrain_mismatch": "terrain mismatch",
    "check_guard": "safety guard",
    "check_integrity": "parameter tampering",
}

HISTORY_S = 180  # seconds of chart history kept for the GUI


class IDSMonitor:
    def __init__(
        self,
        connect: str,
        config: Optional[DetectorConfig] = None,
        alert_log: str = "ids_alerts.jsonl",
        blackbox_dir: Optional[str] = "forensic_snapshots",
        baud: int = 115200,
        on_alert: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_snapshot: Optional[Callable[[str], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
        track_live_state: bool = False,
        gcs_alerts: bool = True,
        gcs_alert_to: Optional[str] = None,
        terrain_listen: Optional[str] = None,
        terrain_ref=None,
        guard=None,
        camera_listen: Optional[str] = None,
    ):
        self.connect = connect
        self.baud = baud
        self.config = config or DetectorConfig()
        self.extractor = FeatureExtractor(flood_rate_ratio=self.config.flood_rate_ratio)
        self.engine = IDSEngine(DETECTORS + list(SUBSYSTEMS), config=self.config, subsystems=SUBSYSTEM_NAMES)
        self.alert_logger = SecureLogger(alert_log)
        self.black_box = None
        if blackbox_dir:
            self.black_box = BlackBoxRecorder(
                pre_buffer_size=self.config.blackbox_pre_buffer,
                post_window_s=self.config.blackbox_post_window_s,
                output_dir=blackbox_dir,
            )
        self.on_alert = on_alert
        self.on_snapshot = on_snapshot
        self.on_status = on_status
        # GUI-only bookkeeping; off in headless `sn1ff3r run`
        self.track_live_state = track_live_state
        self.gcs_alerts = gcs_alerts
        self.gcs_alert_to = gcs_alert_to
        self._alert_out = None
        self.terrain = None
        if terrain_listen:
            from .terrain.feed import TerrainFeed  # stdlib only; skipped entirely when unused
            self.terrain = TerrainFeed(terrain_listen)
        self.terrain_ref = terrain_ref   # terrain.ref.TerrainRef: reference built from live GPS
        self._rel_alt = 0.0
        self.true_pos = None                         # (lat, lon, time) from SIMSTATE, simulator only
        self._inbox: "queue.SimpleQueue" = queue.SimpleQueue()   # terrain events from other threads (lab tests)
        self.track: deque = deque(maxlen=900)        # [t, lat, lon, true_lat, true_lon], about 1 per second
        self._last_track = 0.0
        self.terrain_history: deque = deque(maxlen=300)
        self.guard = guard                           # guard.Guard (stdlib): safety envelope + camera obstacles
        self.camera = None
        if camera_listen:
            from .camera import CameraFeed           # stdlib only
            self.camera = CameraFeed(camera_listen)
        self._lab: "queue.SimpleQueue" = queue.SimpleQueue()      # lab tests handed over from other threads
        self.guard_log: deque = deque(maxlen=40)     # [time, kind, reason]
        self.guard_cam = {"reports": 0, "used": 0, "last": None}
        self.guard_errors, self.guard_last_error, self.guard_error_text = 0, 0.0, ""
        self._limits, self._limits_t = None, 0.0
        self._seen: Dict[str, float] = {}            # message type -> last time seen, for detector health

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.master = None
        self.jam_until = 0.0  # simulated receiver-side jamming (GUI test)

        self.status = "starting"
        self.error: Optional[str] = None
        self.started_at = time.time()
        self.msg_count = 0
        self.dropped_by_jam = 0
        self.type_counts: Dict[str, int] = {}
        self.vehicle: Dict[str, Any] = {}
        self.link: Dict[str, Any] = {}
        self.detector_state: Dict[str, Dict[str, Any]] = {
            fn.__name__: {"last_alert": None, "last_reason": None, "hits": 0} for fn in DETECTORS + list(SUBSYSTEMS)
        }
        self.session_alerts = 0
        self.snapshots_written: List[str] = []
        self.rate_history: deque = deque(maxlen=HISTORY_S)
        self.alt_history: deque = deque(maxlen=HISTORY_S * 2)
        self._last_alt_sample = 0.0

    # ----------------------------------------------------------- control
    def stop(self) -> None:
        self._stop.set()

    def jam(self, seconds: float) -> None:
        """Drop every incoming packet for `seconds` (simulated jamming)."""
        self.jam_until = time.time() + seconds

    def _set_status(self, s: str) -> None:
        self.status = s
        if self.on_status:
            self.on_status(s)

    # -------------------------------------------------------------- loop
    def open(self) -> None:
        """Open the MAVLink link, failing fast with a readable error."""
        from pymavlink import mavutil

        self._set_status(f"connecting to {self.connect}")
        try:
            self.master = mavutil.mavlink_connection(self.connect, baud=self.baud)
        except Exception as e:
            self.error = _connect_hint(self.connect, e)
            self._set_status("error")
            raise ConnectionError(self.error) from e
        if self.gcs_alerts and self.gcs_alert_to:
            self._alert_out = mavutil.mavlink_connection(self.gcs_alert_to)
        self._set_status("waiting for heartbeat")

    def run(self) -> None:
        from pymavlink import mavutil

        if self.master is None:
            self.open()

        if self.terrain is not None:
            self.terrain.start()
        if self.camera is not None:
            self.camera.start()

        while not self._stop.is_set():
            if self.terrain is not None:
                for ev in self.terrain.drain():
                    self._on_terrain(time.time(), ev)
            now = time.time()
            for ev in self._drain_inbox():
                self._on_terrain(now, ev)
            if self.terrain_ref is not None:
                for ev in self.terrain_ref.poll(now, self._claimed_pos(now), self._rel_alt, self.true_pos):
                    self._on_terrain(now, ev)
            if self.guard is not None:
                self._guard_tick(now)
            try:
                msg = self.master.recv_match(blocking=True, timeout=0.5)
            except (OSError, ConnectionError) as e:
                self.error = f"{type(e).__name__}: {e}"
                time.sleep(0.5)
                msg = None
            now = time.time()

            if msg is not None and now < self.jam_until:
                self.dropped_by_jam += 1
                msg = None

            if msg is None:
                self._on_silence(now)
                continue
            self._on_message(now, msg, mavutil)

        if self.terrain is not None:
            self.terrain.stop()
        if self.camera is not None:
            self.camera.stop()
        if self.black_box is not None:
            self._snap(self.black_box.close(time.time()))
        self._set_status("stopped")

    def _on_silence(self, now: float) -> None:
        features = self.extractor.tick(now)
        tick = {"mavpackettype": "_TICK"}
        alerts = self.engine.evaluate(now, tick, features)
        detections = self.engine.last_detections
        self._handle_alerts(alerts, detections, now)
        if self.black_box is not None:
            if detections:
                self._snap(self.black_box.record(now, tick, features, detections))
            else:
                self._snap(self.black_box.poll(now))
        if self.track_live_state:
            self._update_link(now, features)

    def _on_message(self, now: float, msg, mavutil) -> None:
        msg_dict = msg.to_dict()
        msg_dict["_header"] = {
            "srcSystem": msg.get_srcSystem(),
            "srcComponent": msg.get_srcComponent(),
            "seq": msg.get_seq(),
        }
        self.msg_count += 1

        if msg_dict.get("mavpackettype") == "SIMSTATE" and msg_dict.get("lat"):
            self.true_pos = (msg_dict["lat"] / 1e7, msg_dict["lng"] / 1e7, now)   # where the simulator really is

        self._seen[msg_dict.get("mavpackettype")] = now
        if self.guard is not None:
            self._guard_feed(now, msg_dict)
        features = self.extractor.update(now, msg_dict)
        if "gps_alt_rel_m" in features:
            self._rel_alt = features["gps_alt_rel_m"]
        alerts = self.engine.evaluate(now, msg_dict, features)
        detections = self.engine.last_detections
        self._handle_alerts(alerts, detections, now)

        if self.black_box is not None:
            self._snap(self.black_box.record(now, msg_dict, features, detections))

        if self.track_live_state:
            mtype = msg_dict.get("mavpackettype", "?")
            self.type_counts[mtype] = self.type_counts.get(mtype, 0) + 1
            self._update_vehicle(now, msg, msg_dict, features, mavutil)
            self._update_link(now, features)
        elif self.status != "live" and msg_dict.get("mavpackettype") == "HEARTBEAT" \
                and self.extractor.vehicle_sysid is not None:
            self._set_status("live")

    def push_terrain(self, ev: Dict[str, Any]) -> None:
        """Hand a terrain check result to the monitor loop from another thread."""
        self._inbox.put(ev)

    def _drain_inbox(self):
        out = []
        try:
            while True:
                out.append(self._inbox.get_nowait())
        except queue.Empty:
            return out

    def _claimed_pos(self, now: float):
        """Where the GPS says we are: the raw fix if fresh (that is what gets spoofed), else the EKF."""
        x = self.extractor
        if x.last_raw_pos is not None and x.last_raw_pos_time is not None and now - x.last_raw_pos_time < 2.0:
            return x.last_raw_pos
        return x.last_fused_pos

    def _on_terrain(self, now: float, ev: Dict[str, Any]) -> None:
        """A sig_prob result is fed through the engine like any other message."""
        with self._lock:
            self.terrain_history.append([now, float(ev["p_same"]), float(ev.get("mean_diff_deg", 0.0)), ev.get("obs")])
        self._run_check(now, {**ev, "mavpackettype": "TERRAIN_SIG"})

    def _run_check(self, now: float, msg: Dict[str, Any]) -> None:
        """A subsystem report goes through the engine, log and black box like a message."""
        alerts = self.engine.evaluate(now, msg, {})
        detections = self.engine.last_detections
        self.msg_count += 1
        self._handle_alerts(alerts, detections, now)
        if self.black_box is not None:
            self._snap(self.black_box.record(now, msg, {}, detections))
        if self.track_live_state:
            t = msg["mavpackettype"]
            self.type_counts[t] = self.type_counts.get(t, 0) + 1

    # ------------------------------------------------------------- guard
    def push_lab(self, item) -> None:
        """Hand a lab test to the monitor loop from another thread:
        ("camera", report) or ("command", mtype, dict, callback)."""
        self._lab.put(item)

    def _guard_flag(self, now: float, kind: str, reason: str) -> None:
        with self._lock:
            self.guard_log.append([now, kind, reason])
        if not reason.startswith("cannot verify"):       # no fix yet: worth showing, not worth an alert
            self._run_check(now, {"mavpackettype": "GUARD_FLAG", "kind": kind, "reason": reason})

    def _guard_feed(self, now: float, d: Dict[str, Any]) -> None:
        """Telemetry from the drone keeps the guard's model current; commands from anyone else are judged."""
        t, g, x = d.get("mavpackettype"), self.guard, self.extractor
        try:
            if t in COMMANDS_SEEN:
                src = d["_header"]["srcSystem"]
                if x.vehicle_sysid is not None and src is not None and src != x.vehicle_sysid:
                    res = g.command_msg(t, d) if t in GUARD_COMMANDS else None
                    why = res and res[1]
                    if src not in self.config.authorized_source_ids:
                        # same trust rule as the command-injection detector: whatever it asks, this sender isn't allowed to
                        cmd = d.get("command")
                        what = res[0] if res else f"{t}{'' if cmd is None else f' cmd={cmd}'}"
                        extra = f"; it would also break the safety limits: {why}" if why and not why.startswith("cannot verify") else ""
                        self._guard_flag(now, "UNTRUSTED", f"{what} from system {src}, which is not an authorised sender{extra}")
                    elif why:
                        self._guard_flag(now, res[0], why)
            elif x._is_vehicle(d):
                if t == "OBSTACLE_DISTANCE":
                    self.guard_cam["reports"] += 1
                    self.guard_cam["used"] += g.distances(d, now)
                    self.guard_cam["last"] = now
                elif t in ("GLOBAL_POSITION_INT", "HOME_POSITION", "SYS_STATUS") \
                        or (t == "HEARTBEAT" and d.get("autopilot") != MAV_AUTOPILOT_INVALID):
                    g.telemetry_msg(t, d)
        except Exception as e:                            # the guard must never take the IDS down
            self.guard_errors += 1
            self.guard_last_error, self.guard_error_text = now, f"{type(e).__name__}: {e}"


    def _guard_tick(self, now: float) -> None:
        g = self.guard
        try:
            reports = self.camera.drain() if self.camera is not None else []
            while True:
                try:
                    item = self._lab.get_nowait()
                except queue.Empty:
                    break
                if item[0] == "camera":
                    reports.append(item[1])
                elif item[0] == "command":
                    res = g.command_msg(item[1], item[2])
                    why = res and res[1]
                    if why:
                        self._guard_flag(now, res[0], why + " [lab test]")
                    item[3](f"guard: {res[0]} -> {why or 'judged safe'}" if res else "guard: not a movement command")
            for r in reports:
                self.guard_cam["reports"] += 1
                self.guard_cam["used"] += g.camera(r, now)
                self.guard_cam["last"] = now
            new = g.watch(now)
            if new:
                self._guard_flag(now, "AHEAD" if new[1].startswith("ahead") else "STATE", new[1])
            if now - self._limits_t >= 5.0:
                self._limits_t = now
                self._limits = g.limits() if g.ready() else None
        except Exception as e:
            self.guard_errors += 1
            self.guard_last_error, self.guard_error_text = now, f"{type(e).__name__}: {e}"

    def _handle_alerts(self, alerts, detections, now) -> None:
        for d in detections:
            st = self.detector_state.get(d["detector"])
            if st is not None:
                st["hits"] += 1
                st["last_alert"] = now
                st["last_reason"] = d["reason"]
        for alert in alerts:
            self.alert_logger.log(alert)
            self.session_alerts += 1
            if self.gcs_alerts:
                self._send_to_gcs(alert)
            if self.on_alert:
                self.on_alert(alert)

    def _send_to_gcs(self, alert: Dict[str, Any]) -> None:
        name = GCS_NAMES.get(alert["detector"], alert["detector"])
        text = f"SN1FF3R: {name} ({alert['confidence']:.2f})"[:50]
        for link in (self.master, self._alert_out):
            if link is None:
                continue
            try:
                mav = link.mav
                if self.extractor.vehicle_sysid:
                    mav.srcSystem = self.extractor.vehicle_sysid
                mav.srcComponent = 191
                mav.statustext_send(2 if alert["confidence"] >= 0.8 else 4, text.encode())
            except (OSError, ValueError):
                pass

    def _snap(self, path: Optional[str]) -> None:
        if path:
            self.snapshots_written.append(path)
            if self.on_snapshot:
                self.on_snapshot(path)

    # ------------------------------------------------------- live state
    def _update_link(self, now: float, f: Dict[str, float]) -> None:
        with self._lock:
            if "msg_rate_hz" in f:
                self.link["rate_hz"] = f["msg_rate_hz"]
                self.link["baseline_hz"] = f.get("msg_rate_baseline_hz")
                self.link["rate_z"] = f.get("msg_rate_zscore")
                self.rate_history.append((now, f["msg_rate_hz"], f.get("msg_rate_baseline_hz")))
            elif self.jam_until > now or not self.rate_history or now - self.rate_history[-1][0] > 1.5:
                if not self.rate_history or now - self.rate_history[-1][0] >= 1.0:
                    self.rate_history.append((now, 0.0, self.link.get("baseline_hz")))
                    self.link["rate_hz"] = 0.0
            hb = self.extractor.last_heartbeat_time
            self.link["heartbeat_age_s"] = (now - hb) if hb else None

    def _update_vehicle(self, now, msg, d, f, mavutil) -> None:
        mtype = d.get("mavpackettype")
        v = self.vehicle
        with self._lock:
            if mtype == "HEARTBEAT" and d.get("autopilot") != MAV_AUTOPILOT_INVALID \
                    and d["_header"]["srcSystem"] == self.extractor.vehicle_sysid:
                if self.status != "live":
                    self._set_status("live")
                v["sysid"] = d["_header"]["srcSystem"]
                v["type"] = _enum_name(mavutil, "MAV_TYPE", d.get("type"))
                v["autopilot"] = _enum_name(mavutil, "MAV_AUTOPILOT", d.get("autopilot"))
                try:
                    v["mode"] = mavutil.mode_string_v10(msg)
                except Exception:
                    v["mode"] = str(d.get("custom_mode"))
                v["armed"] = bool(d.get("base_mode", 0) & 128)
            elif mtype == "GLOBAL_POSITION_INT" and self.extractor._is_vehicle(d):
                v["lat"] = d.get("lat", 0) / 1e7
                v["lon"] = d.get("lon", 0) / 1e7
                v["alt_msl"] = d.get("alt", 0) / 1000.0
                v["alt_rel"] = d.get("relative_alt", 0) / 1000.0
                v["time_boot_ms"] = d.get("time_boot_ms")
                if now - self._last_track >= 1.0:
                    self._last_track = now
                    tp = self.true_pos if self.true_pos and now - self.true_pos[2] < 3.0 else None
                    self.track.append([now, v["lat"], v["lon"], tp and tp[0], tp and tp[1]])
                v["hdg"] = d.get("hdg", 0) / 100.0 if d.get("hdg", 65535) != 65535 else None
                if now - self._last_alt_sample >= 0.5:
                    self._last_alt_sample = now
                    self.alt_history.append((now, v["alt_msl"], v.get("vfr_alt")))
            elif mtype == "VFR_HUD" and self.extractor._is_vehicle(d):
                v["vfr_alt"] = d.get("alt")
                v["groundspeed"] = d.get("groundspeed")
                v["airspeed"] = d.get("airspeed")
                v["climb"] = d.get("climb")
                v["throttle"] = d.get("throttle")
            elif mtype == "GPS_RAW_INT" and self.extractor._is_vehicle(d):
                v["gps_fix"] = d.get("fix_type")
                v["gps_sats"] = d.get("satellites_visible")
                v["gps_raw_lat"] = d.get("lat", 0) / 1e7
                v["gps_raw_lon"] = d.get("lon", 0) / 1e7
                if "gps_ekf_divergence_m" in f:
                    v["gps_ekf_div_m"] = f["gps_ekf_divergence_m"]
            elif mtype == "SYS_STATUS" and self.extractor._is_vehicle(d):
                mv = d.get("voltage_battery", 0)
                v["battery_v"] = mv / 1000.0 if mv and mv != 65535 else None
                rem = d.get("battery_remaining", -1)
                v["battery_pct"] = rem if rem is not None and rem >= 0 else None
            elif mtype == "STATUSTEXT" and self.extractor._is_vehicle(d):
                texts = v.setdefault("statustext", [])
                texts.append({"time": now, "text": d.get("text", ""), "severity": d.get("severity")})
                del texts[:-8]
            if "gps_ekf_divergence_m" in f:
                v["gps_ekf_div_m"] = f["gps_ekf_divergence_m"]

    def _terrain_snapshot(self, now: float) -> Dict[str, Any]:
        r = self.terrain_ref
        if r is None:
            return {"enabled": self.terrain is not None, "history": list(self.terrain_history)}
        return {"enabled": True, **r.status(), "history": list(self.terrain_history),
                "thresholds": {"warn": self.config.terrain_warn_p_same, "alert": self.config.terrain_alert_p_same}}

    def _health(self, name: str, now: float) -> str:
        """ok | alerting | no data | waiting | error, for the status bar."""
        st = self.detector_state[name]
        if self.status != "live":
            return "waiting"
        if self.engine.errors.get(name) and now - self.engine.last_error.get(name, 0) < 60:
            return "error"
        if st["last_alert"] and now - st["last_alert"] < ACTIVE_S:
            return "alerting"
        ins = DETECTOR_INPUTS.get(name)
        if ins and not any(now - self._seen.get(t, -1e9) < 5 for t in ins):
            return "no data"
        return "ok"

    def _subsystems(self, now: float) -> Dict[str, Any]:
        out = {}
        r = self.terrain_ref
        on = r is not None or self.terrain is not None
        st = self._health("check_terrain_mismatch", now) if on else "off"
        last = self.terrain_history[-1] if self.terrain_history else None
        if st == "ok" and last is None:
            st = "waiting"
        out["terrain"] = {"label": "Terrain check", "enabled": on, "state": st, **self.detector_state["check_terrain_mismatch"],
                          "detail": "no checks yet" if on and last is None else (f"{r.checks if r else len(self.terrain_history)} checks, "
                                    f"last match {last[1] * 100:.0f}%" if on else "off")}
        g = self.guard
        on = g is not None
        st = "off"
        if on:
            st = self._health("check_guard", now)
            if st == "ok" and not g.ready():
                st = "waiting"
            if self.guard_errors and now - self.guard_last_error < 60:
                st = "error"
        c = self.guard_cam
        out["guard"] = {"label": "Safety guard", "enabled": on, "state": st, **self.detector_state["check_guard"],
                        "detail": ((f"last error: {self.guard_error_text}" if st == "error" else self._limits) or "waiting for a position fix") if on else "off",
                        "errors": self.guard_errors, "mode": "flag only",
                        "obstacles": [{"lat": o["lat"], "lon": o["lon"], "alt": o["alt"], "r": o["r"], "age_s": now - o["t"]}
                                      for o in (g.obs[-24:] if on else [])],
                        "flags": [list(f) for f in list(self.guard_log)[-8:]],
                        "camera": {"feed": self.camera is not None, "reports": c["reports"], "used": c["used"],
                                   "age_s": None if c["last"] is None else now - c["last"],
                                   "tracked": len(g.obs) if on else 0}}
        return out

    def snapshot(self) -> Dict[str, Any]:
        """Thread-safe copy of the live state for the GUI."""
        now = time.time()
        with self._lock:
            return {
                "status": self.status,
                "error": self.error,
                "connect": self.connect,
                "uptime_s": now - self.started_at,
                "msg_count": self.msg_count,
                "jammed": now < self.jam_until,
                "jam_remaining_s": max(0.0, self.jam_until - now),
                "dropped_by_jam": self.dropped_by_jam,
                "vehicle": {k: (list(v) if isinstance(v, list) else v) for k, v in self.vehicle.items()},
                "link": dict(self.link),
                "top_types": sorted(self.type_counts.items(), key=lambda kv: -kv[1])[:12],
                "detectors": {fn.__name__: {**self.detector_state[fn.__name__], "state": self._health(fn.__name__, now),
                                            "errors": self.engine.errors.get(fn.__name__, 0)} for fn in DETECTORS},
                "subsystems": self._subsystems(now),
                "session_alerts": self.session_alerts,
                "blackbox": self.black_box.status() if self.black_box else None,
                "rate_history": list(self.rate_history),
                "track": list(self.track),
                "true_pos": self.true_pos and {"lat": self.true_pos[0], "lon": self.true_pos[1],
                                               "age_s": now - self.true_pos[2]},
                "terrain": self._terrain_snapshot(now),
                "alt_history": list(self.alt_history),
                "detector_errors": self.engine.detector_errors,
                "now": now,
            }


def _connect_hint(connect: str, e: Exception) -> str:
    """Turn the common connection failures into something actionable."""
    if isinstance(e, OSError) and e.errno in (errno.EADDRINUSE, errno.EACCES):
        port = connect.rsplit(":", 1)[-1]
        return (f"UDP port {port} is already in use by another program (often MAVProxy itself, "
                f"Mission Planner or QGroundControl, or another sn1ff3r). Give the IDS its own port: "
                f"in the MAVProxy console type  output add 127.0.0.1:14560  and start the IDS with "
                f"--connect udpin:127.0.0.1:14560   (find the other program with: lsof -nP -iUDP:{port})")
    if isinstance(e, (FileNotFoundError, OSError)) and connect.startswith("/dev/"):
        return f"Serial device {connect} not found or not accessible ({e}). Check the cable and --connect."
    return f"Could not open {connect}: {type(e).__name__}: {e}"


def _enum_name(mavutil, enum: str, value) -> Optional[str]:
    try:
        name = mavutil.mavlink.enums[enum][value].name
        return name.replace(enum + "_", "")
    except (KeyError, AttributeError, TypeError):
        return None if value is None else str(value)

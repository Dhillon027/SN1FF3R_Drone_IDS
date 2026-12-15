# SN1FF3R

**A passive, host-based intrusion detection system (IDS) for ArduPilot drones.**

SN1FF3R runs on a companion computer (e.g. a Raspberry Pi 4) next to the flight
controller, reads the vehicle's MAVLink telemetry **read-only**, and raises
alerts when the data shows signs of attack — GPS spoofing, GPS jamming, link
flooding / denial-of-service, command injection, telemetry forgery,
firmware/parameter tampering, and even a *slow, self-consistent* GPS spoof that
telemetry alone cannot catch. 

> **Thesis:** a drone's own telemetry contains enough physics and cross-checks
> to detect most attacks without extra sensors — and where telemetry can be
> faked consistently, an independent downward-looking camera breaks the tie.

- **Passive** — only listens; never commands the flight controller, so it can't become a hazard.
- **Host-based** — lives on the vehicle, so it keeps working even if the ground link is jammed.
- **Light** — core runs on the Python standard library + `pymavlink` + `pyserial`; heavy libraries (numpy / OpenCV / PyYAML) are optional and imported only when their features are enabled.

Built by **Team K@B00T4R\_SC13NCE**, NFSU Gandhinagar, for the PUSHPAK Grand
Challenge 3 — *Security of Drones* (Objective 2).

---

## Table of contents
- [How it works](#how-it-works)
- [What it detects](#what-it-detects)
- [Install](#install)
- [Quick start (SITL)](#quick-start-sitl)
- [Attack lab](#attack-lab)
- [Run on a drone (Raspberry Pi)](#run-on-a-drone-raspberry-pi)
- [Command reference](#command-reference)
- [Ports](#ports)
- [Configuration](#configuration)
- [Forensics](#forensics)
- [Project layout](#project-layout)
- [Hardware](#hardware)
- [Legal & safety](#legal--safety)
- [License](#license)

---

## How it works

```
MAVLink link            (pymavlink: serial / UDP / TCP)
      │  raw messages
      ▼
FeatureExtractor         turns each message into a few numbers,
      │                  maintaining per-vehicle EWMA baselines (O(1))
      ▼
IDSEngine.evaluate()     runs every detector on the message + features
      │                  cooldown → repeat-count instead of log spam
      ├──────────────► SecureLogger      hash-chained JSONL alert log
      ├──────────────► BlackBoxRecorder  ring buffer → SHA-256 sealed incident
      └──────────────► GCS STATUSTEXT    alert echoed to the ground station

Subsystems feed the same engine through synthetic messages:
   terrain → TERRAIN_SIG   (camera vs GPS horizon mismatch)
   guard   → GUARD_FLAG    (safety-envelope / untrusted-command breach)
Parameter integrity runs on demand (sn1ff3r params).
```

Each **detector** is a pure function `(msg, features, config) → (is_attack, confidence, reason)`.
All state lives in the `FeatureExtractor`, whose learned baselines are
exponentially-weighted moving averages — constant time, constant memory, no
stored history. The engine isolates every detector in `try/except`, so a bug in
one can never take the others down.

---

## What it detects

| Threat | How | Detector / subsystem |
|---|---|---|
| **GPS spoofing** | Hard speed cap (40 m/s), raw-GPS-vs-EKF divergence (30 m), learned residual z-score | `gps_spoof` |
| **GPS jamming** | Fix lost, satellites drop ≥6 below baseline, accuracy collapses | `gps_jamming` |
| **DoS / flood** | No HEARTBEAT for 3 s, or rate both 5σ unusual **and** 3× baseline | `dos` |
| **Command injection** | Command from an untrusted system ID, replayed or gapped sequence | `command_injection` |
| **Telemetry tampering** | `GLOBAL_POSITION_INT` vs `VFR_HUD` altitude disagree > 15 m | `telemetry_consistency` |
| **Consistent GPS spoof** | Camera horizon vs GPS-position horizon — Bayesian `P(same place)` | `terrain` (subsystem) |
| **Unsafe / untrusted command** | Flown in a point-mass sim over terrain + obstacles first | `guard` (subsystem) |
| **Firmware / config tampering** | SHA-256 of the parameter table vs a trusted baseline | `params` (on demand) |

**Coverage at a glance:** 7 threat classes across 4 layers — hard physical
rules, EWMA statistics, cross-sensor consistency, and an independent
terrain/vision reference.

---

## Install

Requires Python ≥ 3.9.

```bash
# Core IDS (detection + GUI + attack lab)
pip install .

# With optional features
pip install ".[terrain]"   # numpy — terrain horizon check
pip install ".[vision]"    # numpy + opencv-python — camera visual odometry
pip install ".[yaml]"      # per-airframe YAML config files
pip install ".[all]"       # everything
```

This installs the `sn1ff3r` command.

---

## Quick start (SITL)

You need [ArduPilot SITL](https://ardupilot.org/dev/docs/sitl-simulator-software-in-the-loop.html).
Start the simulator with two MAVLink outputs — one for the IDS, one for the attack tools:

```bash
sim_vehicle.py -v ArduCopter --console --map \
    --out=udp:127.0.0.1:14550 \
    --out=udp:127.0.0.1:14551
```

Then run the IDS with its operator GUI + attack lab:

```bash
sn1ff3r gui --connect udpin:127.0.0.1:14550
```

Open <http://127.0.0.1:8000> for the dashboard.

---

## Attack lab

All attacks are **safe and simulated** — GPS tests only touch SITL's own
`SIM_GPS*` parameters (and restore them); the rest send packets **only to the
IDS's port**, never to the autopilot. Fire one from the CLI (or the GUI's Attack Lab tab):

```bash
sn1ff3r attack gps_spoof            # sudden GPS jump  → GPS spoof detector
sn1ff3r attack command_injection    # rogue DO_SET_MODE → command-injection detector
sn1ff3r attack dos                   # ~1500 Hz flood  → DoS detector
sn1ff3r attack telemetry_forgery     # +150 m altitude → telemetry detector
sn1ff3r attack dos_silence           # how to test heartbeat-loss (jamming)
```

The **terrain** subsystem is validated by a slow `terrain_drift` spoof (via the
GUI / `sim`), which stays under the speed and divergence limits so that *only*
the terrain check catches it.

---

## Run on a drone (Raspberry Pi)

On the Pi, from inside this folder:

```bash
sh install_pi.sh
```

This creates a venv, installs the package, grants serial access, and installs a
**systemd service** that starts at boot in monitoring-only mode:

```
sn1ff3r gui --connect /dev/serial0 --baud 921600 --no-browser --no-attacks
```

Check it with `systemctl status sn1ff3r`. Flight controller side (set on the FC):

```
SERIAL2_PROTOCOL = 2     # MAVLink2 on TELEM2
SERIAL2_BAUD     = 921    # 921600
SR2_POSITION = 4  SR2_EXTRA1 = 4  SR2_RAW_SENS = 2  SR2_EXT_STAT = 2
```

---

## Command reference

| Command | Purpose |
|---|---|
| `sn1ff3r run` | Headless detection loop (the companion-computer mode). |
| `sn1ff3r gui` | Detection + browser dashboard + SITL attack lab. |
| `sn1ff3r dashboard` | The GUI **read-only** over existing log files. |
| `sn1ff3r attack <name>` | Fire one test attack at SITL + a running IDS. |
| `sn1ff3r params baseline\|check` | Capture / verify a parameter-integrity baseline. |
| `sn1ff3r verify log\|snapshot <path>` | Check a log or incident file's tamper-evident chain. |
| `sn1ff3r terrain scan\|compare\|nav\|prob` | Terrain-signature tools. |
| `sn1ff3r guard <map> --fc … --gcs …` | Run the safety guard in-line (add `--block` to drop unsafe commands). |

Run any command with `-h` for its full options.

---

## Ports

| Port / device | Used for | Default |
|---|---|---|
| `udpin:127.0.0.1:14550` | IDS MAVLink input (SITL) — the `--connect` default | 14550 |
| `--sitl-port 14551` | Second MAVProxy output for the GPS spoof & parameter reads | 14551 |
| GUI HTTP (`--host`/`--port`) | Operator dashboard (`0.0.0.0` to expose on the LAN) | 8000 |
| `--terrain-listen udp://…:5514` | Receives `sig_prob` terrain results | 5514 (example) |
| `--camera-listen udp://…:14570` | Camera obstacle reports (JSON) for the guard | 14570 (example) |
| `/dev/serial0` @ 921600 | Hardware UART to the flight controller (on the Pi) | — |

`--connect` accepts `udpin:`/`udpout:`/`tcp:` strings or a serial device
(`/dev/ttyUSB0`, with `--baud`).

---

## Configuration

Every threshold has a built-in multirotor default. To override per airframe,
copy [`configs/multirotor.example.yaml`](configs/multirotor.example.yaml),
edit it, and pass it with `--config` (needs `pip install .[yaml]`):

```bash
sn1ff3r run --connect /dev/serial0 --baud 921600 --config configs/myquad.yaml
```

Unknown keys are rejected; anything omitted keeps its default.

---

## Forensics

- **Hash-chained alert log** (`ids_alerts.jsonl`) — each entry stores the SHA-256
  of the previous one, so editing/removing/reordering any past alert breaks the
  chain. Verify with `sn1ff3r verify log ids_alerts.jsonl`.
- **Forensic black box** — keeps the last 200 messages in a ring buffer; when a
  detector fires it captures the "before" and "after" and writes a single
  SHA-256-sealed incident file. Verify with `sn1ff3r verify snapshot <file>`.

> The log is tamper-**evident**, not a signature — an attacker who rewrites
> *every* later entry would evade it. Copy logs off the vehicle for strong
> non-repudiation.

---

## Project layout

```
src/drone_ids/
├── cli.py                     # the `sn1ff3r` command
├── monitor.py                 # live loop: receive → features → detectors → log/blackbox/GCS
├── config.py                  # all thresholds (dataclass, optional YAML)
├── engine/ids_engine.py       # runs detectors, isolates crashes, cooldown/repeats
├── features/feature_extractor.py  # MAVLink → features; EWMA baselines (O(1))
├── detectors/                 # one pure function per check
│   ├── gps_spoof_detector.py
│   ├── gps_jamming_detector.py
│   ├── dos_detector.py
│   ├── command_injection_detector.py
│   ├── telemetry_manipulation_detector.py
│   ├── terrain_mismatch_detector.py
│   ├── guard_detector.py
│   └── firmware_integrity_checker.py
├── terrain/                   # topo_sig, sig_prob, ref, feed, drone_nav, citymap
├── guard.py, camera.py        # safety-envelope simulator + obstacle intake
├── alerting/                  # logger.py (hash chain), black_box.py (sealed snapshots)
├── params.py                  # parameter-integrity baseline/check
├── sim/                       # attack_injectors.py, flight.py (SITL only)
└── gui/                       # server.py (stdlib HTTP) + static/index.html
configs/                       # example YAML thresholds
install_pi.sh, sn1ff3r.service # Raspberry Pi deployment
```

---

## Hardware

Reference flight build (the IDS is transport-agnostic — it reads decoded
MAVLink over serial, USB, or UDP/WiFi):

- **F450** quad frame (with PDB bottom plate) · **4S LiPo**
- **Holybro Pixhawk 6C Mini** flight controller (ArduCopter)
- **Raspberry Pi 4 (4 GB)** companion computer — runs SN1FF3R
- Power module (PM06-style PM+PDB) · 4× SimonK 30 A ESC · 4× ~2212 920 KV motors
- M10 GPS + compass · FlySky FS-i6X + FS-iA10B RC · SiK 915/433 MHz telemetry
- CP2102 USB-UART (FC TELEM2 → Pi) · UBEC 5 V/3 A for the Pi
- *Optional:* downward camera (terrain/vision), Pi Pico + level converter (wired spoof tests)

---

## Legal & safety

This project is for **authorised research and the team's own aircraft/simulator**.

- No **RF** GPS spoofing or jamming is performed. Spoofing is done in SITL, or on
  hardware via a **wired** signal into the GPS port inside a Faraday bag — never
  over the air. In India, 433 MHz telemetry is licence-free; 915 MHz is not.
- All bench and attack testing is **props-off**.
- The IDS is passive by default and never commands the flight controller; only
  the optional in-line `guard --block` mode can drop commands.

---

## License

[MIT](LICENSE) — © 2026 Team K@B00T4R\_SC13NCE, NFSU Gandhinagar.
*(Change this if your submission requires a different license.)*

# Changelog

All notable changes to SN1FF3R are documented here.

## [1.1.0]

### Added
- **Terrain subsystem** — an independent cross-check that closes the
  internally-consistent GPS-spoof blind spot. Compares the horizon the camera
  sees against the horizon the GPS position implies:
  - `terrain/topo_sig.py` — horizon-signature scan/compare of an elevation map.
  - `terrain/sig_prob.py` — Bayesian `P(same place)` scoring between two signatures.
  - `terrain/drone_nav.py` — monocular visual odometry (OpenCV ORB) for the camera-side position.
  - `terrain/ref.py` — builds the GPS-side reference signature inside the IDS.
  - `terrain/feed.py` — UDP/TCP intake of terrain results.
  - `terrain/citymap.py` — synthetic DEM generator for testing.
  - `detectors/terrain_mismatch_detector.py` — scores the result against local thresholds.
- **Safety guard subsystem** (`guard.py`, `camera.py`) — point-mass safety
  simulator over preloaded terrain + camera obstacles; flags (or, in-line, blocks)
  unsafe or untrusted movement commands.
- **`terrain_drift` attack** — a slow, self-consistent GPS spoof that stays under the
  speed and divergence limits, so only the terrain check catches it.
- **SITL mission flyer** (`sim/flight.py`) — uploads a mission, arms, takes off and
  flies AUTO; refuses to run against anything that isn't SITL.
- Optional dependency extras: `terrain` (numpy), `vision` (opencv-python), `yaml`, `all`.

### Changed
- Operator GUI restyled to a Windows 11 "Fluent" dark theme (CSS only; no logic change).

## [1.0.0]

### Added
- Core passive MAVLink IDS for a companion computer.
- Five message detectors: GPS spoofing (layered), GPS jamming, DoS/flood,
  command injection, telemetry tampering.
- On-demand parameter/firmware integrity check against a trusted baseline.
- EWMA-based per-vehicle behavioural baselines (O(1) time and memory).
- Tamper-evident hash-chained alert log and SHA-256-sealed forensic black box.
- Operator GUI + read-only dashboard (pure standard-library HTTP server).
- SITL attack lab: `gps_spoof`, `command_injection`, `dos`, `dos_silence`, `telemetry_forgery`.
- Raspberry Pi install script + systemd service.

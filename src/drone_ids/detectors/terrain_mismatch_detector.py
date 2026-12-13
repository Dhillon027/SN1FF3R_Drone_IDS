"""
GPS position check against terrain: the camera-estimated position and the
position the autopilot claims should see the same horizon. `sig_prob` scores
that as P(same); a low value means the two disagree (spoofed GPS, or a
visual-navigation fault). The score is re-judged here against our own
thresholds, never against the severity the sender attached.
"""

from ..config import DetectorConfig

_DEFAULT = DetectorConfig()


def check_terrain_mismatch(msg, features, config: DetectorConfig = _DEFAULT):
    if msg.get("mavpackettype") != "TERRAIN_SIG":
        return False, 0.0, None

    p = msg["p_same"]
    if p >= config.terrain_warn_p_same:
        return False, 0.0, None

    detail = (f"mean horizon diff {msg.get('mean_diff_deg', 0.0):.2f} deg, "
              f"max {msg.get('max_diff_deg', 0.0):.2f} deg")
    if p < config.terrain_alert_p_same:
        return True, 0.85, (f"Terrain at the GPS position does not match the camera view "
                            f"(P(same)={p:.3f}, {detail}) — possible GPS spoofing")
    return True, 0.5, f"Terrain match is weak (P(same)={p:.2f}, {detail})"

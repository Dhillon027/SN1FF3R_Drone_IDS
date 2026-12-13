"""sig_prob.py - probabilistic comparison of two topo_sig signatures + IDS feed.

Runs on the companion computer. Typical use: OBS = signature at the
vision-estimated position (drone_nav.py), REF = signature at the position the
GPS / flight controller claims. A low P(same) means the two positions disagree.

One-shot:  python -m drone_ids.terrain.sig_prob obs.npz ref.npz --sink udp://127.0.0.1:5514
Watch dirs: python -m drone_ids.terrain.sig_prob sigs/ ref/ --sink tcp://10.0.0.5:5514
            (pairs files of the same name, e.g. sigs/sig_0003.npz <-> ref/sig_0003.npz)
--sink also accepts a file path or '-' (stdout). Events are one JSON per line;
if the IDS is unreachable they are spooled to ids_spool.jsonl.

Model: azimuths are averaged into --bins sectors; each sector's angle difference is
Gaussian with std --sigma if the places are the same (H0) and --sigma1 if not (H1).
P(same) is the Bayes posterior (with --prior, marginalised over +/- --shift deg of
heading error). p_value is the chi-square tail probability under H0.
"""
import argparse
import json
import math
import os
import socket
import sys
import time

import numpy as np

from . import topo_sig


def _chi2_sf(x, k):
    """Chi-square survival function (Wilson-Hilferty)."""
    z = ((x / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    return 0.5 * math.erfc(z / math.sqrt(2))


def assess(a, b, bins=36, sigma=0.5, sigma1=5.0, prior=0.5, shift=2.0):
    """a, b: signature dicts from topo_sig. Returns dict of probabilities/stats."""
    A, B = a["angles"], b["angles"]
    n = len(A)
    if n != len(B):
        raise ValueError("signatures need the same azimuth count")
    bins = min(bins, n)
    m = n - n % bins
    k = int(round(shift * n / 360.0))
    chi, ll0, ll1 = [], [], []
    for s in range(-k, k + 1):
        d = (A - np.roll(B, s))[:m].reshape(bins, -1).mean(axis=1)
        chi.append(float(np.sum((d / sigma) ** 2)))
        ll0.append(float(np.sum(-0.5 * (d / sigma) ** 2 - math.log(sigma))))
        ll1.append(float(np.sum(-0.5 * (d / sigma1) ** 2 - math.log(sigma1))))
    lse = lambda v: max(v) + math.log(sum(math.exp(x - max(v)) for x in v))
    log_odds = (lse(ll0) - lse(ll1)) + math.log(prior / (1 - prior))
    p_same = 1 / (1 + math.exp(-max(min(log_odds, 700), -700)))
    best = int(np.argmin(chi))
    diff = np.abs(A - np.roll(B, best - k))
    return {"p_same": p_same,
            "p_value": _chi2_sf(chi[best], bins),
            "mean_diff_deg": float(diff.mean()),
            "max_diff_deg": float(diff.max()),
            "heading_shift_deg": (best - k) * 360.0 / n}


def severity(p_same, warn=0.8, alert=0.2):
    return "alert" if p_same < alert else "warning" if p_same < warn else "info"


def emit(event, sink, spool="ids_spool.jsonl"):
    line = json.dumps(event, separators=(",", ":"))
    try:
        if sink == "-":
            print(line, flush=True)
        elif sink.startswith(("udp://", "tcp://")):
            host, port = sink[6:].rsplit(":", 1)
            if sink.startswith("udp://"):
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(line.encode(), (host, int(port)))
            else:
                with socket.create_connection((host, int(port)), timeout=2) as c:
                    c.sendall((line + "\n").encode())
        else:
            with open(sink, "a") as f:
                f.write(line + "\n")
    except OSError as e:
        print(f"ids sink failed ({e}); spooled", file=sys.stderr)
        with open(spool, "a") as f:
            f.write(line + "\n")


def process(obs_path, ref_path, a, sink):
    r = assess(topo_sig.load(obs_path), topo_sig.load(ref_path), a.bins, a.sigma, a.sigma1, a.prior, a.shift)
    ev = {"ts": time.time(), "drone_id": a.drone_id, "type": "terrain_signature_check",
          "severity": severity(r["p_same"], a.warn, a.alert),
          "obs": os.path.basename(obs_path), "ref": os.path.basename(ref_path), **r}
    emit(ev, sink)
    return ev


def main():
    p = argparse.ArgumentParser()
    p.add_argument("obs"); p.add_argument("ref")
    p.add_argument("--sink", default="-")
    p.add_argument("--drone-id", default="uav")
    p.add_argument("--bins", type=int, default=36)
    p.add_argument("--sigma", type=float, default=0.5, help="deg, same-place noise")
    p.add_argument("--sigma1", type=float, default=5.0, help="deg, different-place spread")
    p.add_argument("--prior", type=float, default=0.5, help="prior P(same)")
    p.add_argument("--shift", type=float, default=2.0, help="heading error tolerance, deg")
    p.add_argument("--warn", type=float, default=0.8)
    p.add_argument("--alert", type=float, default=0.2)
    a = p.parse_args()
    if os.path.isdir(a.obs) and os.path.isdir(a.ref):
        done = set()
        while True:
            for f in sorted(os.listdir(a.obs)):
                if f.endswith(".npz") and f not in done and os.path.exists(os.path.join(a.ref, f)):
                    process(os.path.join(a.obs, f), os.path.join(a.ref, f), a, a.sink)
                    done.add(f)
            time.sleep(1)
    else:
        process(a.obs, a.ref, a, a.sink)


if __name__ == "__main__":
    main()

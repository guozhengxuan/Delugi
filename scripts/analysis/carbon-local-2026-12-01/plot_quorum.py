"""Plot the measured quorum delay and its independent RTT-rank prediction."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


if __name__ == "__main__":
    directory = Path(__file__).resolve().parent
    wan = directory.parent / "delta-wan-2026-11-18"
    quorum = json.loads((directory / "quorum.json").read_bytes())
    utc = json.loads((wan / "utc-comparison.json").read_bytes())
    names = json.loads((wan / "network-matrix.json").read_bytes())["regions"]
    figure, (left, right) = plt.subplots(1, 2, figsize=(9.3, 3.55), layout="constrained")
    obs = quorum["mean_ms"]
    pieces = [
        ("To productive REPORT", utc["delugi"]["stages"]["broadcast_to_winning_report"]["mean_ms"][1]),
        ("To first remote OBS", obs["report_to_first_remote_obs"][1]),
        ("To second remote OBS", obs["first_to_second_remote_obs"][1]),
        ("To proposal emission", utc["delugi"]["stages"]["broadcast_to_first_emission"]["mean_ms"][1]
         - utc["delugi"]["stages"]["broadcast_to_winning_report"]["mean_ms"][1]
         - obs["report_to_first_remote_obs"][1] - obs["first_to_second_remote_obs"][1]),
    ]
    positions = np.arange(len(pieces))
    values = [v for _, v in pieces]
    starts = np.r_[0, np.cumsum(values)[:-1]]
    left.barh(positions, values, left=starts, color=["#55789a", "#6b9d99", "#007368", "#75818d"],
              height=0.54)
    for y, start, value in zip(positions, starts, values):
        left.text(start + value + 3, y, f"{value:.1f}", va="center", fontsize=9)
    left.set_yticks(positions, [label for label, _ in pieces])
    left.set(xlim=(0, 337), xlabel="Time since batch broadcast (ms)", title="Delugi until first proposal")
    left.invert_yaxis()

    regions = range(len(names))
    data = quorum["by_estimated_first_leader"]
    rtt = quorum["rtt_prediction"]["per_leader"]
    offsets = (0.075, -0.075)
    for idx, color, marker, label, seq in [
        (0, "#007368", "o", "Measured OBS wait", [data[str(i)]["mean_extra_wait_ms"] for i in regions]),
        (1, "#ba662b", "x", "Pre-run RTT prediction", [rtt[str(i)]["predicted_extra_wait_ms"] for i in regions]),
    ]:
        right.scatter(seq, np.arange(len(names)) + offsets[idx], color=color, marker=marker,
                      s=40, label=label, zorder=3)
    right.set_yticks(list(regions), names)
    right.set(xlim=(0, 193), ylim=(4.5, -0.55), xlabel="First to second remote OBS (ms)",
              title="Extra wait by leader region")
    right.legend(loc="lower left", frameon=False, fontsize=9)
    for ax in (left, right):
        ax.spines[["right", "top"]].set_visible(False)
        ax.grid(axis="x", alpha=0.16)
        ax.set_axisbelow(True)
    figure.savefig(directory / "wan-quorum.png", dpi=175)

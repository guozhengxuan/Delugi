"""Plot descriptor delivery and verified output at the replica missing a payload."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


if __name__ == "__main__":
    directory = Path(__file__).resolve().parent
    evidence = json.loads((directory / "recovery.json").read_text())
    delays = [0, 120, 600]
    cases = {row["case"]: row for row in evidence["rows"]}
    rows = [cases[f"missing-data-{d}"] for d in delays]
    figure, ax = plt.subplots(figsize=(6.5, 3.4), layout="constrained")
    for key, title, color, marker in [
        ("receiver_output", "Verified output at the receiver", "#006663", "o"),
        ("receiver_descriptor_delivery", "Descriptor delivery at the receiver", "#664a9a", "s"),
    ]:
        values = [row[key]["2"] for row in rows]
        ax.plot(delays, values, marker=marker, color=color, label=title, linewidth=2)
        for x, y in zip(delays, values):
            ax.annotate(str(y), (x, y), xytext=(3, 6 if key == "receiver_output" else -15),
                        textcoords="offset points", color=color, fontsize=9)
    ax.set(xlabel="Extra delay on a DATA reply (virtual ticks)", ylabel="Round 2 event time (virtual ticks)",
           xticks=delays, xlim=(-22, 635), ylim=(0, 790))
    ax.legend(frameon=False, loc="upper left")
    ax.grid(axis="y", alpha=0.18)
    ax.spines[["top", "right"]].set_visible(False)
    figure.savefig(directory / "payload-recovery.png", dpi=175)

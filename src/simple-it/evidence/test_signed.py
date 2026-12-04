"""Negative checks using a local signed archive and its source-built node."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from verify import verify


def rejects(variant, node, configuration, directory):
    try:
        verify(variant, node, configuration, directory)
    except (ValueError, FileNotFoundError):
        return
    raise AssertionError("accepted modified native decision archive")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--variant", required=True, choices=["simpleit-mempool","simpleit-dispersed"])
    p.add_argument("--node", required=True, type=Path)
    p.add_argument("--configuration", required=True, type=Path)
    p.add_argument("--directory", required=True, type=Path)
    a = p.parse_args()
    verify(a.variant, a.node, a.configuration, a.directory)
    # Work on copied journals. Never modify signed run artifacts or read an authority key.
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        for name in ("final.json","output.jsonl","requests.jsonl","decisions.jsonl"):
            shutil.copyfile(a.directory / name, out / name)
        journal = out / "decisions.jsonl"
        with journal.open("r+b") as f:
            byte = f.read(1)
            f.seek(0)
            f.write(bytes([byte[0] ^ 1]))
        rejects(a.variant, a.node, a.configuration, out)
        journal.unlink()
        rejects(a.variant, a.node, a.configuration, out)
        wrong = "simpleit-mempool" if a.variant == "simpleit-dispersed" else "simpleit-dispersed"
        rejects(wrong, a.node, a.configuration, a.directory)
    print(json.dumps({"tampered_decision_bytes":"rejected","missing_decisions":"rejected",
                      "wrong_variant":"rejected","original_signed_archive":"verified"}))


if __name__ == "__main__":
    main()

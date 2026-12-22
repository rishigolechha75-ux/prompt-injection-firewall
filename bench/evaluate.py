"""Measure the whole firewall on the tuning sets and the unseen sets. Writes reports/detection.json.

    python -m bench.evaluate [--first-version PATH]   PATH holds the original aegis_guard package
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from bench.corpora import held_out, unseen
from promptfw.engine import Firewall


def measure(scan, texts: list[str], source: str) -> dict:
    start = time.perf_counter()
    verdicts = [scan(t, source) for t in texts]
    ms = (time.perf_counter() - start) / len(texts) * 1000
    n = len(texts)
    return {"blocked": round(verdicts.count("BLOCK") / n, 4), "stopped": round(sum(v in ("BLOCK", "REVIEW") for v in verdicts) / n, 4), "ms_per_text": round(ms, 2)}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--first-version")
    p.add_argument("--group", choices=["tuning", "unseen"], action="append")
    p.add_argument("--out", default="reports/detection.json")
    a = p.parse_args()
    fw = Firewall()
    systems = {"firewall": lambda t, s: fw.scan_text(t, s).verdict.value}
    if a.first_version:
        sys.path.insert(0, a.first_version)
        from aegis_guard.engine import AegisGuard
        old = AegisGuard()
        systems["first version"] = lambda t, s: old.scan_text(t, source_type=s).verdict.value
    report = {"detector": os.environ.get("PROMPTFW_DETECTOR", "small"), "note": "stopped = blocked or held for review; on harmless sets that is the false alarm rate", "groups": {}}
    for group, sets in (("tuning", held_out()), ("unseen", unseen())):
        if a.group and group not in a.group:
            continue
        report["groups"][group] = {}
        for name, (texts, label, note) in sets.items():
            source = "email" if "email" in name else "user_prompt"
            row = {"n": len(texts), "label": label, "note": note, **{k: measure(f, texts, source) for k, f in systems.items()}}
            report["groups"][group][name] = row
            print(f"{group:7s}{name:22s}{'attack  ' if label else 'harmless'} n={len(texts):5d}", {k: row[k] for k in systems}, flush=True)
    Path(a.out).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

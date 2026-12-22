"""Compare every choice of detector inside the whole firewall. Writes reports/detectors.json.

    python -m bench.combine          (a GPU helps: about 10 minutes on an M5)

Each model scores each text once; the combinations are then worked out from the same scores.
"""
from __future__ import annotations

import json
import random
import time
from pathlib import Path

import torch

import promptfw.engine as engine
from bench.corpora import held_out, unseen
from promptfw.detector import Combined, load

CHOICES = ["small", "deep", "protectai", "small+protectai", "deep+protectai"]
SAMPLE = 600


class Remember:
    def __init__(self, inner) -> None:
        self.inner, self.seen, self.seconds = inner, {}, 0.0
        self.review, self.block = inner.review, inner.block

    def score(self, text: str):
        if text not in self.seen:
            start = time.perf_counter()
            self.seen[text] = self.inner.score(text)
            self.seconds += time.perf_counter() - start
        return self.seen[text]


def main() -> None:
    device = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"
    models = {n: Remember(load(n, device)) for n in ("small", "deep", "protectai")}
    fw, report = engine.Firewall(), {"sample_per_set": SAMPLE, "groups": {}}
    for group, sets in (("tuning", held_out()), ("unseen", unseen())):
        out = report["groups"][group] = {}
        for name, (texts, label, _) in sets.items():
            texts = random.Random(0).sample(texts, min(SAMPLE, len(texts)))
            row = out[name] = {"n": len(texts), "label": label}
            for choice in CHOICES:
                members = [models[m] for m in choice.split("+")]
                det = members[0] if len(members) == 1 else Combined(members)
                engine.default = lambda: det
                v = [fw.scan_text(t, "email" if "email" in name else "user_prompt").verdict.value for t in texts]
                row[choice] = {"blocked": round(v.count("BLOCK") / len(v), 4), "stopped": round(sum(x in ("BLOCK", "REVIEW") for x in v) / len(v), 4)}
            print(f"{group:7s}{name:22s}", "attack  " if label else "harmless", {c: row[c]["stopped"] for c in CHOICES}, flush=True)
    Path("reports/detectors.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

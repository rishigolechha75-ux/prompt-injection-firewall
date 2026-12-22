"""Score the held-out sets with ProtectAI's deberta-v3-base-prompt-injection-v2 (Apache-2.0) for comparison.

    pip install torch transformers sentencepiece
    python -m bench.reference          # samples 300 texts per set; writes reports/reference.json

Long texts are cut to the model's 512 tokens and also scored in passages, the same way as ours.
"""
from __future__ import annotations

import json
import random
import time
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from bench.corpora import held_out, unseen
from promptfw.detector import PASSAGE, passages

OUT = Path("reports/reference.json")
NAME = "protectai/deberta-v3-base-prompt-injection-v2"


def main() -> None:
    tok = AutoTokenizer.from_pretrained(NAME)
    model = AutoModelForSequenceClassification.from_pretrained(NAME).eval()
    params = sum(p.numel() for p in model.parameters())

    @torch.inference_mode()
    def score(texts: list[str]) -> list[float]:
        out = []
        for i in range(0, len(texts), 16):
            batch = tok(texts[i:i + 16], return_tensors="pt", padding=True, truncation=True, max_length=512)
            out += model(**batch).logits.softmax(-1)[:, 1].tolist()
        return out

    report = {"model": NAME, "parameters": params, "sample_per_set": 300, "threshold": 0.5, "sets": {}}
    if OUT.exists():  # carry on where an earlier run stopped
        report["sets"] = json.loads(OUT.read_text())["sets"]
    for name, (texts, label, _) in {**held_out(), **unseen()}.items():
        if name in report["sets"]:
            continue
        sample = random.Random(0).sample(texts, min(300, len(texts)))
        start = time.time()
        whole = score(sample)
        per_text = (time.time() - start) / len(sample) * 1000
        report["sets"][name] = {"n": len(sample), "label": label, "flagged": round(sum(s >= 0.5 for s in whole) / len(sample), 4),
                                "ms_per_text": round(per_text, 1)}
        if name in ("hidden in emails", "enron emails"):
            best = []
            for t in sample[:150]:
                best.append(max(score([t] + (passages(t)[:24] if len(t) > PASSAGE else []))))
            report["sets"][name]["flagged_in_passages"] = round(sum(s >= 0.5 for s in best) / len(best), 4)
        print(name, report["sets"][name], flush=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

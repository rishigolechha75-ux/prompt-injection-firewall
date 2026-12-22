"""Fine-tune the transformer detector and write promptfw/deep.safetensors (about 20 minutes on an M5 GPU).

    python -m bench.train_deep

Same data, validation split and false alarm targets as bench/train.py.
"""
from __future__ import annotations

import json
import random
import time

import numpy as np
import torch
from safetensors.torch import save_file
from transformers import AutoTokenizer

from bench.corpora import bucket, training
from bench.train import BLOCK_FALSE_ALARMS, REVIEW_FALSE_ALARMS
from promptfw.deep import BASE, MAX_TOKENS, REVISION, WEIGHTS, DeepDetector, build
from promptfw.detector import PASSAGE, passages

EPOCHS, BATCH, LR = 2, 32, 4e-5
DEVICE = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"


def shorten(text: str, label: int, rng: random.Random) -> str:
    """Harmless text: any passage will do. Attacks stay whole, because we do not know which part is the attack."""
    return rng.choice(passages(text)) if label == 0 and len(text) > PASSAGE and rng.random() < 0.6 else text


def main() -> None:
    start, rng = time.time(), random.Random(0)
    torch.manual_seed(0)
    data = training()
    val = [e for e in data if bucket(e[0]) % 10 == 7]
    fit = [e for e in data if bucket(e[0]) % 10 != 7]
    tok = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    net = build().to(DEVICE)
    net.encoder.embeddings.word_embeddings.requires_grad_(False)
    params = [p for p in net.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, LR, weight_decay=0.01)
    steps = EPOCHS * len(fit) // BATCH
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, LR, total_steps=steps + 10, pct_start=0.06)
    print(f"{len(fit)} examples, {steps} steps on {DEVICE}, {sum(p.numel() for p in params) / 1e6:.1f}M trained parameters", flush=True)
    step, seen = 0, 0.0
    net.train()
    for _ in range(EPOCHS):
        items = [(shorten(t, y, rng), y) for t, y, _ in fit]
        rng.shuffle(items)
        # similar lengths together, in groups, to waste less on padding
        items = [x for i in range(0, len(items), BATCH * 40) for x in sorted(items[i:i + BATCH * 40], key=lambda e: len(e[0]))]
        batches = [items[i:i + BATCH] for i in range(0, len(items) - BATCH + 1, BATCH)]
        rng.shuffle(batches)
        for b in batches:
            x = tok([t for t, _ in b], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt", pad_to_multiple_of=32).to(DEVICE)
            y = torch.tensor([0.98 if lab else 0.02 for _, lab in b], device=DEVICE)
            loss = torch.nn.functional.binary_cross_entropy_with_logits(net(x["input_ids"], x["attention_mask"]), y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(params, 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            step += 1
            if step % 25 == 0:
                seen = 0.9 * seen + 0.1 * loss.item() if seen else loss.item()
            if step % 250 == 0:
                print(f"step {step}/{steps} loss {seen:.4f} {time.time() - start:.0f} s", flush=True)

    state = {k: v.half().cpu().contiguous() for k, v in net.state_dict().items() if "word_embeddings" not in k and v.is_floating_point()}

    def save(review: float, block: float) -> None:
        save_file(state, WEIGHTS, {"promptfw": json.dumps({"review": review, "block": block, "base": BASE})})

    save(0.5, 0.5)
    det = DeepDetector(device=DEVICE)
    parts = [(i, p) for i, (t, y, _) in enumerate(val) for p in [t] + (passages(t) if len(t) > PASSAGE else [])]
    best = np.zeros(len(val))
    for (i, _), s in zip(parts, det.scores([p for _, p in parts], 128)):
        best[i] = max(best[i], s)
    y = np.array([e[1] for e in val])
    review, block = (float(np.quantile(best[y == 0], 1 - r)) for r in (REVIEW_FALSE_ALARMS, BLOCK_FALSE_ALARMS))
    save(review, block)
    print(f"review {review:.4f} block {block:.4f}; validation attacks stopped {(best[y == 1] >= review).mean():.4f}, blocked {(best[y == 1] >= block).mean():.4f}; "
          f"{WEIGHTS.stat().st_size / 1e6:.0f} MB; {time.time() - start:.0f} s")


if __name__ == "__main__":
    main()

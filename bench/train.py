"""Train the detector and write promptfw/model.bin.

    python -m bench.fetch && python -m bench.train

Thresholds come from a validation split of the training sources. The held-out and unseen sets are not used here.
"""
from __future__ import annotations

import json
import time
import warnings

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

from bench.corpora import bucket, training
from promptfw.detector import BUCKETS, MODEL, Detector, features, words_of

warnings.filterwarnings("ignore", category=FutureWarning)
REVIEW_FALSE_ALARMS, BLOCK_FALSE_ALARMS = 0.01, 0.001


def matrix(texts: list[str]) -> csr_matrix:
    ptr, idx, val = [0], [], []
    for t in texts:
        f = sorted(features(words_of(t)))
        idx += f
        val += [1 / max(1, len(f)) ** 0.5] * len(f)
        ptr.append(len(idx))
    return csr_matrix((np.array(val, dtype=np.float32), np.array(idx), np.array(ptr)), shape=(len(texts), BUCKETS))


def save(clf: LogisticRegression, review: float, block: float) -> None:
    w = clf.coef_[0]
    scale = float(np.abs(w).max() / 127)
    head = json.dumps({"bias": float(clf.intercept_[0]), "scale": scale, "review": review, "block": block}).encode()
    MODEL.write_bytes(len(head).to_bytes(4, "little") + head + np.round(w / scale).astype(np.int8).tobytes())


def main() -> None:
    start = time.time()
    data = training()
    val = [e for e in data if bucket(e[0]) % 10 == 7]
    fit = [e for e in data if bucket(e[0]) % 10 != 7]
    print(f"{len(fit)} training, {len(val)} validation examples ({time.time() - start:.0f} s)", flush=True)
    x, y = matrix([e[0] for e in fit]), np.array([e[1] for e in fit])
    xv, yv = matrix([e[0] for e in val]), np.array([e[1] for e in val])
    best = None
    for c in (10, 30):
        clf = LogisticRegression(C=c, solver="liblinear", class_weight="balanced").fit(x, y)
        ap = average_precision_score(yv, clf.decision_function(xv))
        print(f"C={c}: average precision {ap:.4f} on validation ({time.time() - start:.0f} s)", flush=True)
        if best is None or ap > best[0] + 1e-4:
            best = ap, c, clf
    ap, c, clf = best
    save(clf, 0.5, 0.5)
    det = Detector()  # thresholds use the shipped scorer, passages and rounding included
    harmless = np.sort([det.score(t)[0] for t, lab, _ in val if lab == 0])
    review = float(np.quantile(harmless, 1 - REVIEW_FALSE_ALARMS))
    block = float(np.quantile(harmless, 1 - BLOCK_FALSE_ALARMS))
    save(clf, review, block)
    print(f"C={c}, review at {review:.3f}, block at {block:.3f}, {MODEL.stat().st_size / 1e6:.2f} MB, {time.time() - start:.0f} s")


if __name__ == "__main__":
    main()

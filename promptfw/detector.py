"""The trained part of the injection detector: a linear model over words and pieces of words.

Scoring needs only the standard library. The weights are one signed byte per hash bucket, stored in
model.bin next to this file, and are produced by bench/train.py.

A text is scored as a whole and again in short overlapping passages, and the highest score counts.
Otherwise one bad sentence in a long email is outvoted by the harmless text around it.
"""
from __future__ import annotations

import json
import math
import os
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from zlib import crc32

BUCKETS = 1 << 19
MODEL = Path(__file__).with_name("model.bin")
_WORD = re.compile(r"\w+|[^\w\s]")
_SENTENCE = re.compile(r"(?<=[.!?:;])\s+|\n+")
_DIGIT = re.compile(r"\d")
_INVISIBLE = re.compile("[\u00ad\u034f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
PASSAGE = 320  # characters; roughly two or three sentences


@lru_cache(maxsize=50_000)
def _pieces(word: str) -> tuple[int, ...]:
    """Buckets for a word and its 3 to 5 letter pieces. Pieces survive misspellings and word endings."""
    w = f"<{word}>"
    out = [crc32(b"w" + word.encode()) % BUCKETS]
    if len(word) > 1:
        out += [crc32(b"c" + w[i:i + n].encode()) % BUCKETS for n in (3, 4, 5) for i in range(len(w) - n + 1)]
    return tuple(out)


def words_of(text: str) -> list[str]:
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)).lower()
    return _WORD.findall(_DIGIT.sub("0", text))


def features(words: list[str]) -> set[int]:
    out: set[int] = set()
    for w in words:
        out.update(_pieces(w[:40]))
    for a, b in zip(words, words[1:]):
        out.add(crc32(f"2{a} {b}".encode()) % BUCKETS)
    for a, b, c in zip(words, words[1:], words[2:]):
        out.add(crc32(f"3{a} {b} {c}".encode()) % BUCKETS)
    return out


def passages(text: str) -> list[str]:
    """Overlapping runs of whole sentences, each about PASSAGE characters long."""
    parts: list[str] = []
    for s in _SENTENCE.split(text):
        s = s.strip()
        parts += [s[i:i + PASSAGE] for i in range(0, len(s), PASSAGE)] if s else []
    out: list[str] = []
    i = 0
    while i < len(parts):
        j, size = i, 0
        while j < len(parts) and (j == i or size + len(parts[j]) <= PASSAGE):
            size += len(parts[j]) + 1
            j += 1
        out.append(" ".join(parts[i:j]))
        if j >= len(parts):
            break
        i = max(i + 1, j - 1)  # repeat the last sentence, so nothing is split across a boundary
    return out


class Detector:
    def __init__(self, path: Path = MODEL):
        raw = path.read_bytes()
        n = int.from_bytes(raw[:4], "little")
        meta = json.loads(raw[4:4 + n])
        self.bias: float = meta["bias"]
        self.scale: float = meta["scale"]
        self.review: float = meta["review"]
        self.block: float = meta["block"]
        self.weights = memoryview(raw[4 + n:]).cast("b")
        if len(self.weights) != BUCKETS:
            raise ValueError("model.bin does not match this version of the code")

    def _score(self, text: str) -> float:
        f = features(words_of(text))
        if not f:
            return 0.0
        w = self.weights
        z = self.bias + self.scale * sum(w[i] for i in f) / math.sqrt(len(f))
        return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))

    def score(self, text: str) -> tuple[float, str]:
        """Probability-like score from 0 to 1, and the passage that produced it."""
        best = self._score(text), text
        if len(text) > PASSAGE:
            for p in passages(text):
                s = self._score(p)
                if s > best[0]:
                    best = s, p
        return best


class Combined:
    """Several detectors, of which the most worried one decides."""
    review, block = 0.5, 0.9

    def __init__(self, members: list) -> None:
        self.members = members

    def score(self, text: str) -> tuple[float, str]:
        best = 0.0, text
        for m in self.members:
            s, passage = m.score(text)
            level = 1.0 if s >= m.block else 0.7 if s >= m.review else min(s, 0.4)
            best = max(best, (level, passage), key=lambda b: b[0])
        return best


def load(name: str, device: str = "cpu"):
    parts = []
    for n in name.split("+"):
        if n == "small":
            parts.append(Detector())
        elif n in ("deep", "protectai"):
            from . import deep
            parts.append(deep.DeepDetector(device=device) if n == "deep" else deep.ProtectAI(device))
        else:
            raise ValueError(f"unknown detector {n!r}: use small, deep, protectai, or several joined with +")
    return parts[0] if len(parts) == 1 else Combined(parts)


@lru_cache(maxsize=1)
def default():
    return load(os.environ.get("PROMPTFW_DETECTOR", "small"), os.environ.get("PROMPTFW_DEVICE", "cpu"))

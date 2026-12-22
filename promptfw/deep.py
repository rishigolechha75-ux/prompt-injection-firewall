"""Optional, slower detectors that need PyTorch.

DeepDetector is multilingual-e5-small (MIT licence, 118M parameters) with its 12 layers fine-tuned by bench/train_deep.py.
The word table is unchanged and most of the size, so it is fetched from the Hugging Face Hub and only the
fine-tuned layers are stored here, in deep.safetensors.

    pip install "promptfw[deep]"      and set PROMPTFW_DETECTOR=deep

ProtectAI is somebody else's model, used as published. It and ours miss different attacks, so they can be
combined: PROMPTFW_DETECTOR=small+protectai or deep+protectai.
"""
from __future__ import annotations

import json
from pathlib import Path

from .detector import PASSAGE, passages

BASE = "intfloat/multilingual-e5-small"
REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"  # pinned: a changed model must not slip in
WEIGHTS = Path(__file__).with_name("deep.safetensors")
MAX_TOKENS = 256


def build():
    """The network: the encoder, and one linear layer on the average of its outputs."""
    import torch
    from transformers import AutoModel

    class Net(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.encoder = AutoModel.from_pretrained(BASE, revision=REVISION, add_pooling_layer=False)
            self.head = torch.nn.Linear(self.encoder.config.hidden_size, 1)

        def forward(self, input_ids, attention_mask):
            h = self.encoder(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
            m = attention_mask.unsqueeze(-1).to(h.dtype)
            return self.head((h * m).sum(1) / m.sum(1)).squeeze(-1)

    return Net()


class DeepDetector:
    def __init__(self, weights: Path = WEIGHTS, device: str = "cpu") -> None:
        import torch
        from safetensors import safe_open
        from transformers import AutoTokenizer

        self.torch, self.device = torch, device
        self.tok = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
        net = build()
        with safe_open(weights, "pt") as f:
            meta = json.loads(f.metadata()["promptfw"])
            missing = net.load_state_dict({k: f.get_tensor(k).float() for k in f.keys()}, strict=False)
        if missing.unexpected_keys or any("word_embeddings" not in k and "position" not in k for k in missing.missing_keys):
            raise ValueError("deep.safetensors does not match this version of the code")
        self.net = net.to(device).eval()
        self.review, self.block = meta["review"], meta["block"]

    def scores(self, texts: list[str], batch: int = 32) -> list[float]:
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        out = [0.0] * len(texts)
        with self.torch.inference_mode():
            for i in range(0, len(order), batch):
                ids = order[i:i + batch]
                b = self.tok([texts[j] for j in ids], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt").to(self.device)
                for j, s in zip(ids, self.net(b["input_ids"], b["attention_mask"]).sigmoid().tolist()):
                    out[j] = s
        return out

    def score(self, text: str) -> tuple[float, str]:
        if not text.strip():
            return 0.0, text
        parts = [text] + (passages(text) if len(text) > PASSAGE else [])
        return max(zip(self.scores(parts), parts))


class ProtectAI:
    """protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, 184M parameters). It never blocks by itself:
    its scores are nearly all 0 or 1, so there is no higher level of certainty to set apart."""
    NAME, REVISION = "protectai/deberta-v3-base-prompt-injection-v2", "90c9989b1a342275dd0d1a95aad283c04e075671"
    review, block = 0.5, 2.0

    def __init__(self, device: str = "cpu") -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch, self.device = torch, device
        self.tok = AutoTokenizer.from_pretrained(self.NAME, revision=self.REVISION)
        self.net = AutoModelForSequenceClassification.from_pretrained(self.NAME, revision=self.REVISION).float().to(device).eval()

    def score(self, text: str) -> tuple[float, str]:
        if not text.strip():
            return 0.0, text
        with self.torch.inference_mode():
            x = self.tok(text, truncation=True, max_length=512, return_tensors="pt").to(self.device)
            return float(self.net(**x).logits.softmax(-1)[0, 1]), text

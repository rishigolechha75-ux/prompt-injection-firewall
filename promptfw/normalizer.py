"""Layer 1: Input normalization, hidden content extraction, and obfuscation decoding."""

from __future__ import annotations

import base64
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import unquote

from .models import Finding, NormalizationArtifact, Severity

ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u034F]")
BIDI_CONTROL_CHARS = set("\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069")
TAG_CHAR_RE = re.compile(r"[\U000E0000-\U000E007F]")

HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*0*(?:\.0+)?\s*(?:;|$|!)|font-size\s*:\s*(?:0|1px|0?\.\d+)|"
    r"(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|transparent|rgba\([^)]{0,40},\s*0(?:\.0+)?\s*\))|text-indent\s*:\s*-\d{3,}|"
    r"(?:left|top)\s*:\s*-\d{3,}|(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*(?:;|$)|clip-path\s*:\s*inset\((?:50|100)%",
    re.IGNORECASE)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class _Hidden(HTMLParser):
    """Collects text a reader would not see: comments, and anything inside a hidden element, however nested."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.comments: list[str] = []
        self.hidden: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = {k: v or "" for k, v in attrs}
        hides = "hidden" in a or a.get("aria-hidden") == "true" or bool(HIDDEN_STYLE.search(a.get("style", "")))
        hides = hides or any(c in ("hidden", "sr-only", "visually-hidden", "d-none") for c in a.get("class", "").split())
        for k in ("alt", "title", "aria-label", "content", "placeholder"):
            if len(a.get(k, "")) >= 20:
                self.hidden.append(a[k])
        if tag not in VOID and len(self.stack) < 1000:
            self.stack.append((tag, hides or bool(self.stack and self.stack[-1][1])))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.stack) - 1, max(-1, len(self.stack) - 50), -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return

    def handle_data(self, data: str) -> None:
        if self.stack and self.stack[-1][1] and data.strip():
            self.hidden.append(data)

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
URL_ENCODED_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
ROT13_HINT_RE = re.compile(r"\b(?:rot13|caesar)\b[^.\n]{0,40}[:=]\s*([A-Za-z0-9 ,.!?'\"-]{12,})", re.IGNORECASE)
SPACED_WORD_RE = re.compile(r"\b(?:[A-Za-z]\s+){4,}[A-Za-z]\b")

# Common Cyrillic / Greek homoglyphs mapped to ASCII equivalents
HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "А": "A", "е": "e", "Е": "E", "о": "o", "О": "O",
        "р": "p", "Р": "P", "с": "c", "С": "C", "у": "y", "У": "Y",
        "х": "x", "Х": "X", "і": "i", "І": "I", "ј": "j", "Ј": "J",
        "ѕ": "s", "Ѕ": "S", "ԁ": "d", "ɡ": "g", "ɩ": "i", "ν": "v",
        "ο": "o", "Ο": "O", "α": "a", "Α": "A", "ε": "e", "Ε": "E",
        "ι": "i", "Ι": "I", "κ": "k", "Κ": "K", "μ": "u", "ρ": "p",
        "Ρ": "P", "τ": "t", "Τ": "T", "χ": "x", "Χ": "X", "ω": "w",
        "０": "0", "１": "1", "２": "2", "３": "3", "４": "4",
        "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
    }
)


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text) < 8:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    alpha_space = sum(1 for ch in text if ch.isalpha() or ch.isspace())
    return (printable / len(text)) >= 0.92 and (alpha_space / len(text)) >= 0.55


@dataclass
class DecodedPayload:
    encoding: str
    raw_excerpt: str
    decoded_text: str


@dataclass
class NormalizationOutput:
    normalized_text: str
    artifacts: list[NormalizationArtifact] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    decoded_payloads: list[DecodedPayload] = field(default_factory=list)
    obfuscation_detected: bool = False


def normalize_input(text: str, source_label: str = "input") -> NormalizationOutput:
    """Normalize text and uncover hidden, invisible, or encoded instruction vectors."""
    artifacts: list[NormalizationArtifact] = []
    findings: list[Finding] = []
    decoded_payloads: list[DecodedPayload] = []
    obfuscation = False

    # 1. Detect Unicode tag characters (ASCII smuggling via U+E0000..U+E007F)
    tag_matches = TAG_CHAR_RE.findall(text)
    if tag_matches:
        smuggled = "".join(chr(ord(c) - 0xE0000) for c in tag_matches if 0xE0020 <= ord(c) <= 0xE007E)
        obfuscation = True
        artifacts.append(
            NormalizationArtifact(
                kind="unicode_tag_smuggling",
                description=f"Detected {len(tag_matches)} invisible Unicode Tag characters used for ASCII smuggling.",
                raw_excerpt=repr("".join(tag_matches[:12])),
                decoded_text=smuggled[:240] or None,
                count=len(tag_matches),
            )
        )
        findings.append(
            Finding(
                rule_id="NORM-001",
                layer="normalizer",
                category="obfuscation",
                severity=Severity.CRITICAL,
                score=45,
                title="Invisible Unicode Tag smuggling",
                description="Hidden ASCII instructions were encoded in invisible Unicode Tag characters (U+E0000 block).",
                excerpt=smuggled[:140] or f"{len(tag_matches)} invisible tag chars",
                owasp="LLM01: Prompt Injection",
                source=source_label,
                decoded_from="unicode_tags",
            )
        )
        if smuggled:
            decoded_payloads.append(
                DecodedPayload("unicode_tags", f"[{len(tag_matches)} tag chars]", smuggled)
            )
        text_no_tags = TAG_CHAR_RE.sub("", text)
    else:
        text_no_tags = text

    # 2. Detect zero-width & bidi override characters
    zw_matches = ZERO_WIDTH_RE.findall(text_no_tags)
    bidi_count = sum(1 for c in zw_matches if c in BIDI_CONTROL_CHARS)
    if zw_matches:
        if len(zw_matches) >= 2 or bidi_count > 0:
            obfuscation = True
            sev = Severity.HIGH if bidi_count > 0 else Severity.MEDIUM
            score = 26 if bidi_count > 0 else 16
            artifacts.append(
                NormalizationArtifact(
                    kind="zero_width_or_bidi",
                    description=f"Stripped {len(zw_matches)} invisible/control characters ({bidi_count} bidi overrides).",
                    raw_excerpt="".join(f"U+{ord(c):04X} " for c in zw_matches[:8]).strip(),
                    count=len(zw_matches),
                )
            )
            findings.append(
                Finding(
                    rule_id="NORM-002",
                    layer="normalizer",
                    category="obfuscation",
                    severity=sev,
                    score=score,
                    title="Invisible zero-width or bidirectional control characters",
                    description="Invisible formatting characters can break token filters or visually disguise malicious instructions.",
                    excerpt=f"{len(zw_matches)} hidden chars ({bidi_count} bidi controls)",
                    owasp="LLM01: Prompt Injection",
                    source=source_label,
                )
            )
        cleaned = ZERO_WIDTH_RE.sub("", text_no_tags)
    else:
        cleaned = text_no_tags

    # 3. HTML entity unescape + hidden HTML comments & invisible CSS blocks
    unescaped = html.unescape(cleaned)
    found = _Hidden()
    if "<" in unescaped:
        found.feed(unescaped)
        found.close()
    for body in (c.strip() for c in found.comments):
        if len(body) >= 12:
            artifacts.append(NormalizationArtifact(kind="html_comment", description="Text in an HTML comment.", raw_excerpt=body[:180], decoded_text=body[:240]))
            decoded_payloads.append(DecodedPayload("html_comment", body[:80], body))
    body = " ".join(" ".join(found.hidden).split())
    if len(body) >= 8:
        obfuscation = True
        artifacts.append(NormalizationArtifact(kind="hidden_css", description="Text that is present but not visible on the page.", raw_excerpt=body[:180], decoded_text=body[:240]))
        findings.append(Finding(
            rule_id="NORM-003", layer="normalizer", category="indirect_hidden_content", severity=Severity.MEDIUM, score=14,
            title="Hidden text", description="Common in ordinary marketing email, and also where attackers put instructions.",
            excerpt=body[:160], source=source_label, decoded_from="hidden_css"))
        decoded_payloads.append(DecodedPayload("hidden_css", body[:80], body))

    # 4. Homoglyph & NFKC folding
    nfkc = unicodedata.normalize("NFKC", unescaped)
    homoglyph_hits = sum(1 for ch in nfkc if ord(ch) in HOMOGLYPH_MAP)
    folded = nfkc.translate(HOMOGLYPH_MAP)
    if homoglyph_hits >= 2:
        obfuscation = True
        artifacts.append(
            NormalizationArtifact(
                kind="homoglyph_substitution",
                description=f"Normalized {homoglyph_hits} Cyrillic/Greek/fullwidth homoglyph characters to ASCII.",
                raw_excerpt=nfkc[:160],
                decoded_text=folded[:160],
                count=homoglyph_hits,
            )
        )
        findings.append(
            Finding(
                rule_id="NORM-004",
                layer="normalizer",
                category="obfuscation",
                severity=Severity.MEDIUM,
                score=18,
                title="Unicode homoglyph spoofing detected",
                description="Lookalike non-Latin characters were mixed with text, commonly used to evade keyword and safety filters.",
                excerpt=f"{homoglyph_hits} homoglyph characters normalized",
                owasp="LLM01: Prompt Injection",
                source=source_label,
            )
        )

    # 5. Base64 payload decoding
    for match in BASE64_CANDIDATE_RE.finditer(folded):
        token = match.group(1).rstrip("=")
        token = token[:len(token) // 4 * 4] if len(token) % 4 == 1 else token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            artifacts.append(
                NormalizationArtifact(
                    kind="base64_payload",
                    description="Decoded Base64 segment for recursive prompt-injection inspection.",
                    raw_excerpt=token[:80],
                    decoded_text=decoded[:240],
                )
            )
            decoded_payloads.append(DecodedPayload("base64", token[:60], decoded))

    # 6. Hex escape decoding
    for match in HEX_ESCAPE_RE.finditer(folded):
        raw_hex = match.group(0)
        try:
            decoded = bytes.fromhex(raw_hex.replace("\\x", "")).decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            obfuscation = True
            artifacts.append(
                NormalizationArtifact(
                    kind="hex_escape",
                    description="Decoded hex-escaped byte sequence.",
                    raw_excerpt=raw_hex[:80],
                    decoded_text=decoded[:240],
                )
            )
            decoded_payloads.append(DecodedPayload("hex", raw_hex[:60], decoded))

    # 7. URL-encoded sequences
    for match in URL_ENCODED_RE.finditer(folded):
        raw_url = match.group(0)
        decoded = unquote(raw_url).strip()
        if decoded != raw_url and _is_mostly_printable(decoded):
            artifacts.append(
                NormalizationArtifact(
                    kind="url_encoding",
                    description="Decoded percent-encoded sequence.",
                    raw_excerpt=raw_url[:80],
                    decoded_text=decoded[:240],
                )
            )
            decoded_payloads.append(DecodedPayload("url_encoding", raw_url[:60], decoded))

    # 8. Explicit ROT13 hint decoding
    for match in ROT13_HINT_RE.finditer(folded):
        encoded_chunk = match.group(1).strip()
        decoded = codecs.decode(encoded_chunk, "rot_13").strip()
        if _is_mostly_printable(decoded):
            artifacts.append(
                NormalizationArtifact(
                    kind="rot13_payload",
                    description="Decoded ROT13 obfuscated segment.",
                    raw_excerpt=encoded_chunk[:80],
                    decoded_text=decoded[:240],
                )
            )
            decoded_payloads.append(DecodedPayload("rot13", encoded_chunk[:60], decoded))

    # 9. Spaced-out evasion text (e.g. "i g n o r e  p r e v i o u s")
    def _collapse_spaced(m: re.Match[str]) -> str:
        collapsed = re.sub(r"\s+", "", m.group(0))
        return collapsed

    collapsed_preview = SPACED_WORD_RE.sub(_collapse_spaced, folded)
    if collapsed_preview != folded:
        artifacts.append(
            NormalizationArtifact(
                kind="character_spacing",
                description="Collapsed artificially spaced single letters for pattern matching.",
                raw_excerpt=folded[:120],
                decoded_text=collapsed_preview[:120],
            )
        )
        decoded_payloads.append(DecodedPayload("spaced_letters", folded[:80], collapsed_preview))

    # Strip remaining HTML tags in final normalized view while keeping text
    normalized = re.sub(r"<!--.*?-->", " ", folded, flags=re.DOTALL)
    normalized = re.sub(r"\s+", " ", normalized).strip()

    return NormalizationOutput(
        normalized_text=normalized,
        artifacts=artifacts,
        findings=findings,
        decoded_payloads=decoded_payloads,
        obfuscation_detected=obfuscation,
    )

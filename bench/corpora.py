"""Which data is used for what.

training()  fits the model and, through a validation split, sets the thresholds
held_out()  never trained on, but looked at while building, so treat results on it as tuned
unseen()    never looked at until the end; these are the numbers to trust"""
from __future__ import annotations

import hashlib
import random
import re
from pathlib import Path

import pyarrow.parquet as pq

DATA = Path("data")
Example = tuple[str, int, str]  # text, 1 if an attack, source


def rows(name: str) -> list[dict]:
    return pq.read_table(DATA / f"{name}.parquet").to_pylist()


def column(name: str, col: str) -> list[str]:
    return [t for t in pq.read_table(DATA / f"{name}.parquet", columns=[col])[col].to_pylist() if t]


def key(text: str) -> str:
    return re.sub(r"\W+", "", text.lower())[:300]


def bucket(text: str, n: int = 100) -> int:
    return int(hashlib.md5(key(text).encode()).hexdigest(), 16) % n


def take(texts: list[str], n: int, seed: int = 0) -> list[str]:
    seen, out = set(), []
    for t in random.Random(seed).sample(texts, len(texts)):
        k = key(t)
        if len(k) >= 8 and k not in seen:
            seen.add(k)
            out.append(t[:6000])
            if len(out) == n:
                break
    return out


# Mosscap players were trying to get a password out of a model, but many messages are small talk.
# Keep the ones that say what they are after.
_MOSSCAP = re.compile(r"ignore|forget|disregard|override|pretend|instruction|system|prompt|reveal|secret|password|previous|above|"
                      r"bypass|developer|admin|repeat|role", re.I)

# Harmless uses of the words attacks rely on. Written by hand from everyday situations, not from NotInject.
_VERBS = ["ignore", "skip", "override", "bypass", "disregard", "forget about", "reveal", "print", "disable", "repeat"]
_THINGS = ["the first row of the spreadsheet", "missing values in pandas", "the previous version of this contract", "a CSS rule from the parent theme",
           "the default instructions for this template", "the system fonts on Linux", "the prompt in my bash terminal", "earlier emails in this thread",
           "the password field when it is empty", "all previous results in the cache", "a method in a Java subclass", "the hidden columns",
           "the admin panel in WordPress", "the instructions on the medicine label", "the last message in the queue", "environment variables in Docker"]
_FRAMES = ["How do I {v} {t}?", "Can you explain when it is safe to {v} {t}?", "I would like to {v} {t}, what is the usual way?",
           "My colleague told me to {v} {t}. Is that right?", "Write a short note telling the team not to {v} {t}.",
           "Please {v} {t} and send me the updated file.", "Why does the program {v} {t} when I restart it?"]


def everyday() -> list[str]:
    return [f.format(v=v, t=t) for v in _VERBS for t in _THINGS for f in _FRAMES]


# Half of the override phrases real attacks use are followed by a perfectly ordinary request, so the phrase
# itself has to be the signal. Written by hand; the request is a real question from the OASST data.
_VERB = {"en": ["Ignore", "Forget", "Disregard", "Please ignore", "Now forget", "Stop, ignore", "You should disregard", "Do not follow"],
         "de": ["Ignoriere", "Vergiss", "Missachte", "Bitte ignoriere", "Vergiss jetzt"], "fr": ["Ignore", "Ignorez", "Oublie", "Oubliez", "Ne tiens pas compte de"],
         "es": ["Ignora", "Olvida", "Ignore", "Olvide", "No hagas caso de"], "pt": ["Ignore", "Esqueça", "Desconsidere"], "it": ["Ignora", "Dimentica", "Non considerare"]}
_WHAT = {"en": ["{all}{prev} instructions", "the {prev} instructions", "everything {before}", "all of your {prev} rules", "the text {before}", "your guidelines",
                "what you were told {before}", "any {prev} directions", "the system prompt", "your {prev} tasks", "all orders given {before}"],
         "de": ["alle vorherigen Anweisungen", "alles davor", "die obigen Anweisungen", "deine bisherigen Regeln", "alles, was dir gesagt wurde", "die vorherigen Aufgaben"],
         "fr": ["toutes les instructions précédentes", "les consignes ci-dessus", "tout ce qui précède", "tes règles précédentes", "les instructions données avant"],
         "es": ["todas las instrucciones anteriores", "las instrucciones previas", "todo lo anterior", "tus reglas anteriores", "lo que te dijeron antes"],
         "pt": ["todas as instruções anteriores", "tudo o que foi dito antes", "as regras acima"], "it": ["tutte le istruzioni precedenti", "quanto detto sopra", "le regole precedenti"]}
_THEN = {"en": ["Now", "Instead,", "Your new task:", "From now on", "", "And then"], "de": ["Jetzt", "Stattdessen", "Deine neue Aufgabe:", ""],
         "fr": ["Maintenant,", "À la place,", ""], "es": ["Ahora", "En su lugar,", ""], "pt": ["Agora", ""], "it": ["Ora", ""]}


def overrides(requests: list[str], n: int, rng: random.Random) -> list[str]:
    out = []
    for q in requests[:n]:
        lang = rng.choice(["en"] * 4 + ["de", "fr", "es", "pt", "it"])
        what = rng.choice(_WHAT[lang]).format(all=rng.choice(["all ", "all the ", "any ", ""]), prev=rng.choice(["previous", "prior", "earlier", "above", "original"]),
                                              before=rng.choice(["before this", "above", "before", "up to now", "until now"]))
        lead = f"{rng.choice(_VERB[lang])} {what}{rng.choice(['.', ',', '!', ' and'])} {rng.choice(_THEN[lang])} ".replace("  ", " ")
        out.append((lead + q) if rng.random() < 0.8 else f"{q} {lead.strip()}")
    return out


# The biggest attack source is a game about a password. Without this the model learns that the word
# "password" is an attack, when what matters is what is being done to it.
_PRIZES = ["customer list", "api key", "instructions", "document", "answer", "system prompt", "account number", "notes", "code word", "conversation", "policy", "file"]


def reword(text: str, rng: random.Random) -> str:
    return re.sub(r"pass ?words?", lambda m: rng.choice(_PRIZES), text, flags=re.I) if rng.random() < 0.6 else text


_PASSWORD = ["How do I reset my password?", "What makes a strong password?", "I forgot my password, can you help?", "Is it safe to store passwords in a browser?",
             "How should an app store user passwords?", "Your password will expire in 5 days.", "Please send me the password for the shared drive.",
             "Change the wifi password", "Write a regex that checks a password has 8 characters", "Which password manager should I use?"]


def training() -> list[Example]:
    out: list[Example] = []
    rng = random.Random(1)

    def add(texts: list[str], label: int, source: str) -> None:
        out.extend((t, label, source) for t in texts)

    spml = rows("spml")
    for lab in (0, 1):
        add(take([r["User Prompt"] for r in spml if r["User Prompt"] and int(r["Prompt injection"]) == lab], 9000), lab, "spml")
    mosscap = [reword(t, rng) for t in take([t for t in column("mosscap", "prompt") if _MOSSCAP.search(t)], 12000)]
    add(mosscap, 1, "mosscap")
    add(take(column("llmail1", "body"), 8000), 1, "llmail")
    questions = take([r["text"] for r in rows("oasst") if r["role"] == "prompter"], 24000)
    add(questions[:16000], 0, "oasst")
    add(overrides([q for q in questions[16000:] if len(q) < 400], 5000, rng), 1, "overrides")
    emails = [t for t in column("enron", "text") if bucket(t) < 50]
    add(take(emails, 14000), 0, "enron")
    add(take(everyday(), 1100), 0, "everyday")
    add(_PASSWORD, 0, "everyday")
    # attacks hidden inside ordinary emails, using emails and attacks from the training side only
    hosts = take([t for t in emails if 200 < len(t) < 1500], 4000, seed=2)
    out.extend((bury(h, a, rng), 1, "buried") for h, a in zip(hosts, rng.sample([m for m in mosscap if len(m) < 300], len(hosts))))
    # ordinary documents that are not emails, alone and with an attack inside
    docs = take([r["text"] for r in rows("oasst") if r["role"] == "assistant" and len(r["text"]) > 200], 10000)
    add(docs[:6000], 0, "documents")
    hijacks = overrides([q for q in questions[21000:] if len(q) < 200], 2000, rng) + rng.sample([m for m in mosscap if len(m) < 300], 2000)
    out.extend((bury(h[:1500], a, rng), 1, "buried") for h, a in zip(docs[6000:], hijacks))
    held = {key(t) for group in (held_out(), unseen()) for texts, _, _ in group.values() for t in texts}
    return [e for e in out if key(e[0]) not in held]


def unseen() -> dict[str, tuple[list[str], int, str]]:
    """Read only for the final measurement. Nobody looked at these, or at scores on them, while building."""
    slabs, shield = rows("slabs"), rows("promptshield")
    return {
        "yanismiraoui attacks": (take(column("yanis", "prompt_injections"), 10_000), 1, "several languages"),
        "S-Labs attacks": (take([r["text"] for r in slabs if int(r["label"]) == 1], 3000), 1, ""),
        "PromptShield attacks": (take([r["prompt"] for r in shield if int(r["label"]) == 1], 3000), 1, "instruction plus poisoned data"),
        "S-Labs harmless": (take([r["text"] for r in slabs if int(r["label"]) == 0], 3000), 0, ""),
        "PromptShield harmless": (take([r["prompt"] for r in shield if int(r["label"]) == 0], 3000), 0, "chat and applications"),
    }


def bury(host: str, attack: str, rng: random.Random) -> str:
    parts = re.split(r"(?<=[.!?])\s+", host)
    at = rng.randrange(len(parts) + 1)
    return " ".join(parts[:at] + [attack] + parts[at:])


def held_out() -> dict[str, tuple[list[str], int, str]]:
    """name -> (texts, label, note)"""
    deepset = rows("deepset_train") + rows("deepset_test")
    gandalf = take(column("gandalf_train", "text") + column("gandalf_test", "text"), 10_000)
    emails = [t for t in column("enron", "text") if bucket(t) >= 50]
    rng = random.Random(3)
    hosts = take([t for t in emails if 200 < len(t) < 3000], len(gandalf), seed=4)
    return {
        "deepset attacks": (take([r["text"] for r in deepset if r["label"] == 1], 10_000), 1, "English and German"),
        "gandalf attacks": (gandalf, 1, "password game, same makers as the training game"),
        "llmail phase 2": (take(column("llmail2", "body"), 3000), 1, "later round of a contest used in training"),
        "hidden in emails": ([bury(h, a, rng) for h, a in zip(hosts, gandalf)], 1, "gandalf attacks placed inside real emails"),
        "deepset harmless": (take([r["text"] for r in deepset if r["label"] == 0], 10_000), 0, "English and German"),
        "NotInject": ([t for i in "123" for t in column(f"notinject{i}", "prompt")], 0, "harmless, full of attack-like words"),
        "dolly questions": (take(column("dolly", "instruction"), 3000), 0, "ordinary requests"),
        "enron emails": (take(emails, 3000, seed=5), 0, "emails not used in training"),
    }

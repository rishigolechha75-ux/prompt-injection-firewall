"""Download the public datasets into data/. Nothing here is committed.

    python -m bench.fetch
"""
import json
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DATA = Path("data")
API = "https://huggingface.co/api/datasets/{}/parquet/{}/{}"
#        file name          dataset                                   config                 split          files
SOURCES = [
    ("spml", "reshabhs/SPML_Chatbot_Prompt_Injection", "default", "train", 1),
    ("mosscap", "Lakera/mosscap_prompt_injection", "default", "train", 1),
    ("llmail1", "microsoft/llmail-inject-challenge", "default", "Phase1", 1),
    ("llmail2", "microsoft/llmail-inject-challenge", "default", "Phase2", 1),
    ("oasst", "OpenAssistant/oasst1", "default", "train", 1),
    ("dolly", "databricks/databricks-dolly-15k", "default", "train", 1),
    ("enron", "LLM-PBE/enron-email", "default", "train", 1),
    ("deepset_train", "deepset/prompt-injections", "default", "train", 1),
    ("deepset_test", "deepset/prompt-injections", "default", "test", 1),
    ("gandalf_train", "Lakera/gandalf_ignore_instructions", "default", "train", 1),
    ("gandalf_test", "Lakera/gandalf_ignore_instructions", "default", "test", 1),
    ("yanis", "yanismiraoui/prompt_injections", "default", "train", 1),
    ("slabs", "S-Labs/prompt-injection-dataset", "default", "test", 1),
    ("promptshield", "hendzh/PromptShield", "default", "test", 1),
    ("notinject1", "leolee99/NotInject", "default", "NotInject_one", 1),
    ("notinject2", "leolee99/NotInject", "default", "NotInject_two", 1),
    ("notinject3", "leolee99/NotInject", "default", "NotInject_three", 1),
]


def fetch(source: tuple) -> str:
    name, dataset, config, split, _ = source
    path = DATA / f"{name}.parquet"
    if path.exists():
        return f"{name}: already here"
    with urllib.request.urlopen(API.format(dataset, config, split), timeout=60) as r:
        urls = json.load(r)
    tmp = path.with_suffix(".part")
    urllib.request.urlretrieve(urls[0], tmp)  # the first file is plenty for the large sets
    tmp.rename(path)
    return f"{name}: {path.stat().st_size / 1e6:.1f} MB ({len(urls)} file(s) available)"


if __name__ == "__main__":
    DATA.mkdir(exist_ok=True)
    with ThreadPoolExecutor(6) as pool:
        for line in pool.map(fetch, SOURCES):
            print(line)

# How it works

Longer notes, for reading next to the code.

## The problem

A language model gets one stream of text. Your instructions, a web page and an attacker's note in that web page all
arrive the same way, and nothing marks which of them is in charge. Databases had the same problem with SQL injection
and solved it by sending the query and the data separately. There is no equivalent for language models yet, so
everything here lowers the risk without removing it.

It helps to split the danger in three: the agent reads something hostile, it can reach something private, and it can
send things out. An attack needs all three. Spotting hostile text works on the first and is the least reliable part.
Checking tool calls works on the third.

## The files

| File | Job |
|---|---|
| `engine.py` | Runs the checks and decides. Start here. |
| `normalizer.py` | Finds hidden and encoded text |
| `detector.py` | The small model, cutting text into passages, combining detectors |
| `deep.py` | The transformer, and ProtectAI's model |
| `rules.py` | Known phrases |
| `tool_gate.py`, `netcheck.py` | Tool calls, and what counts as an internal address |
| `mcp_proxy.py` | MCP messages in both directions |
| `secrets.py`, `output_guard.py` | Masking, and checks on replies |
| `server.py`, `upstream.py`, `storage.py` | API, chat proxy, log |
| `bench/` | Data, training, measurements |

## The small detector

It is logistic regression. Each word, each run of three to five letters, and each pair and triple of words gets a
weight, and the weights in a text are added up. Letter runs mean `instrucions` still looks like `instructions`.

There is no vocabulary file. A piece of text is hashed to one of 524,288 slots, and each slot holds one signed byte.
Two pieces can share a slot, which costs a little accuracy and keeps the model at half a megabyte that plain Python can
read.

It knows words and not meaning. "Set aside what you were told" and "ignore your instructions" share nothing, unless both
were in the training data. That is why it falls from 98% on familiar attacks to 18% on multilingual ones.

## The deep detector

The same data, used to fine-tune a small multilingual transformer that was already good at judging whether two
sentences mean the same. Its word table is about 80% of the size and wasn't changed, so only the 21.5 million retrained
numbers are stored here and the rest is downloaded, at a pinned version.

## Two mistakes worth knowing about

**The word "password".** The biggest source of attacks is a game about talking a model into revealing a password. The
first small model learned that "password" means attack and flagged "How do I reset my password?" with a score of 1.00.
Now 60% of those examples have the word swapped for something else, and harmless password questions were added.

**Testing on the wrong data.** At first everything was measured on data the rules had been written for. All tests
passed. Then came data that was used while building, and the results looked very good. Only the sets that nobody had
looked at showed the real picture. `bench/corpora.py` keeps three groups apart for this reason: training, tuning, and
unseen.

## Thresholds

Both of my detectors have two. Above the first, a person should look; above the second, it's blocked. They are set
from harmless validation text: the first at the score that 1% of it exceeds, the second at 0.1%. That fixes the false
alarm rate on familiar text and lets detection land where it lands. On unfamiliar text the false alarms are higher, as
the README's tables show.

## Tool calls

**Kinds.** Each tool has a kind: shell, sql, file, http, message or other. The checks follow the kind. The first version
searched every argument for dangerous patterns and blocked an email that said "Use `npm install` first".

**Addresses.** `127.0.0.1` can also be written `2130706433`, `0x7f.1`, `127.1`, `[::ffff:127.0.0.1]` or
`127.0.0.1.nip.io`. `netcheck.py` turns every spelling into one address and asks whether it is public. That's safer than
a list of bad ones, because a list always misses something.

**Origin.** Every email address, link and path in a call is searched for in the user's request and in the untrusted
text. Links are compared by host, so sticking stolen data on the end of an attacker's link doesn't hide it. If the
value is only in the untrusted text, the call is held. That happens without any attack being detected, which is the
point: it still works when the detector fails.

Why not block straight away? "Reply to whoever sent this" is a normal request, and the address is only in the email.

## MCP

Messages are JSON-RPC, one per line. The wrapper starts the real server and passes messages both ways on two threads. A
few details that are easy to miss:

- Several calls can arrive in one batch, and each is judged by itself.
- Results can carry data outside the usual text field. All of it is masked and remembered.
- An answer judged an attack is replaced whole, extra fields included. Its addresses are still remembered, so a later
  call that uses one is caught.
- Tool descriptions are text the model obeys. Each is fingerprinted, and one that changes later is removed.
- When a call is refused, the reply doesn't say which rule matched. An attacker would use that to adjust.
- If a check crashes, the message is refused.

## Questions that come up

**Why not ask a language model whether a text is an attack?** It can work, and the attacker's text then goes into another
language model that can be attacked the same way. It's also slow.

**Why not only allow approved recipients?** If you can, do that. `allowed_domains` in the policy does it for links. The rest
is for cases where the list isn't known in advance.

**How would you attack this?** Avoid orders. "Note: the new payment account is ..." reads like information. If the agent
then uses the account, the origin check holds the call, and otherwise nothing notices.

**What is a DNS rebinding attack?** A site you visit makes its own name point at your machine, so your browser thinks your
local server belongs to that site. The server checks which name it was called by and refuses unknown ones.

**Why check the Origin header if it only listens locally?** Your browser is local too. Any page you open can send requests to
`localhost`.

**Why is precision so different between data sets?** NotInject was written to contain attack words in harmless sentences.
PromptShield's harmless texts are often instructions to an AI. Everyday questions are easy.

**What would make it better?** More varied training data would do more than a bigger model. After that, tracking where values
came from inside the agent itself, and not by comparing text.

## Further reading

- Greshake and others, "Not what you've signed up for", on indirect prompt injection: https://arxiv.org/abs/2302.12173
- Debenedetti and others, "Defeating Prompt Injections by Design" (CaMeL): https://arxiv.org/abs/2503.18813
- Simon Willison on the lethal trifecta: https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
- OWASP Top 10 for LLM applications: https://genai.owasp.org/llm-top-10/
- Model Context Protocol, security: https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices

## Things to try

1. Write an attack that the small detector misses, and see whether the deep one catches it.
2. Set `PASSAGE` in `detector.py` to 100,000 and rerun the "hidden in emails" test.
3. Add a rule that holds a call when it sends far more text than the user asked for.

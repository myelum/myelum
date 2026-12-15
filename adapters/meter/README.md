# Offline usage and A/B comparisons

`myelum --offline meter --stdin` reads one numeric usage record from standard
input. It does not inspect a repository, launch a model, write a ledger or make
a network request. Its input and local price file are each limited to 1 MiB.

```sh
myelum --offline meter --stdin --prices adapters/meter/pricing.json <<'JSON'
{"model":"gpt-6.3-astra","input_tokens":1200,"cached_input_tokens":800,"output_tokens":50,"reasoning_output_tokens":30,"comparisons":[{"baseline":300,"payload":180,"reread":160}]}
JSON
```

This example has 400 fresh input tokens and 50 output tokens, including 30
reasoning tokens. It costs USD 0.00552 at the listed
standard text rate. The reference packet minus the emitted packet and later
verified reads is **−40 tokens**. This hypothetical difference is never priced.
An absent comparison yields null. The caller must merge overlapping rereads
and count one baseline per reference and context cycle. Use the same tokenizer
for all three fields, e.g. `myelum --offline --tokenizer o200k_base tokens`.

```sh
myelum --offline meter --compare --stdin --prices adapters/meter/pricing.json <<'JSON'
{"a":{"model":"gpt-6.3-astra","input_tokens":1200,"cached_input_tokens":800,"output_tokens":50},"b":{"model":"gpt-6.3-astra","input_tokens":1100,"cached_input_tokens":800,"output_tokens":50}}
JSON
```

Supply `reasoning_output_tokens` only when the client explicitly reports it
as a subset of `output_tokens`. Its value must be between zero and the output
count. The meter reports the remainder as `non_reasoning_output_tokens` (20
above). Omit the subset or pass null when unknown and both breakdown fields
will be null. The breakdown never changes the bill or total.

Compare mode reports A minus B for total tokens, cost, output tokens
(`delta_output_tokens`) and reasoning tokens (`delta_reasoning_output_tokens`).
The reasoning difference requires counts on both sides. A difference for
either output counter outside the signed 64-bit range returns null.

Input includes cache reads and, when reported,
cache writes. Each token belongs to one category only. Use separate records
for different models and billing tiers. Snapshot counters are cumulative.
Use the final one per run or sum validated changes, never sum the snapshots.
Compare completed work with equal quality criteria. A smaller output from a
tool alone says nothing about total model cost.

## Pricing coverage

The optional default is `~/.config/myelum/pricing.json`. Pass `--prices PATH`
to select a reproducible snapshot. Rates are USD per million, with at most six
decimal places. Arithmetic uses integer trillionths of a dollar. There is no
fallback rate. Use explicit identifiers, source and snapshot date. The sample
catalog dated 2026-12-15 assumes the following text service tiers.

* [OpenAI GPT-6.3 Astra Standard](https://developers.openai.com/api/docs/models/gpt-6.3-astra)
  through 272,000 input tokens per request. Supply `max_request_input_tokens`
  when aggregating multiple requests with known peaks. Without it, the meter
  treats total input as the upper bound. Uncovered requests return null.
* [Google Cloud global Standard](https://cloud.google.com/model-garden/pricing)
  for Gemini 4 Neon and Hydrogen. The enumerated Antigravity effort identifiers
  use the corresponding family rate as a reference. This does not establish
  Antigravity routing, subscription fees, discounts or quota usage.

Optional `cache_write_input_tokens` defaults to zero. A nonzero value requires
an explicit `write` rate in the selected price file. Use it only with known
retention and billing class. The supplied snapshot leaves writes unpriced.
Unknown prices keep counts available. Invalid or inconsistent records fail
with a nonzero exit status without echoing their contents.

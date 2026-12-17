# alert-bench

Score a decision model, or any other judge, on your own labelled security alerts.

A decision model answers a yes/no question about a log or an alert with a probability. Perplexity
released one for security, Guardian 1 Decider, on 16 December 2026. Its documentation says to label a
sample of your own logs, pick a cut-off there, and pick it again whenever the model or the question
changes. alert-bench is that test in one Python file with no dependencies.

**Status, v0.2.** `score` and `compare` are tested and used. `ask`, and the asking half of `daily`, follow
the request and response shapes the providers documented on 17 December 2026 and are tested with a stand-in
sender. They have not yet been run against the live service.

## What it tells you

- How well the model ranks attacks above routine alerts (AUC).
- The highest cut-off that misses no attack in your `dev` alerts, and what that cut-off does on your
  `holdout` alerts: attacks missed, and routine alerts sent to a person.
- The same counts at fixed cut-offs from 0.10 to 0.90.
- What the run cost.
- The same table for any yes/no judge you already have: your rules, another tool, or your analysts.
- Whether the answers changed since the last run, alert by alert (`compare` and `daily`, below).

## Run it

With Python 3.8 or later:

```
export PERPLEXITY_API_KEY=...
python3 alert_bench.py ask examples/wazuh-lab-68.json --out guardian.answers.json
python3 alert_bench.py score examples/wazuh-lab-68.json \
    --answers guardian=guardian.answers.json \
    --verdicts rules=examples/triagle-rules.verdicts.json
```

Through OpenRouter instead: set `OPENROUTER_API_KEY` and add `--provider openrouter` to `ask`.

`ask` saves after every answer. If it stops, run the same command again and it carries on.

## Your own alerts

Write a JSON list, or one JSON object per line:

```
{"id": "a001", "alert": { ...the alert as your tool wrote it... }, "label": true, "split": "dev"}
```

| Field | Meaning |
| --- | --- |
| `alert` | The alert itself, as any JSON. |
| `label` | `true`: an attack step a person must see. `false`: routine. `null`: a judgement call, which is not scored. |
| `split` | Optional. `dev` or `holdout`. The cut-off is chosen on `dev` and shown on `holdout`. |
| `id` | Optional. Without one, items are numbered in file order. |

A verdicts file for a yes/no judge is `{"a001": true, "a002": false}`, with `true` where that judge sends
the alert to a person.

The question asked about each alert can be changed with `--question`. A cut-off does not carry over from
one question to another, so score each question on its own.

## The daily check

A model behind an API can change without notice, and a cut-off that was right on Monday can miss an attack
on Tuesday. The model's own documentation says to pick the cut-off again whenever the model changes. It
does not tell you when that is. This does.

```
python3 alert_bench.py compare alerts.json --before monday.answers.json --after tuesday.answers.json
```

It lists every alert whose answer changed sides at the cut-off, attacks first:

```
**2 answers changed sides.** 1 labelled attack is now closed. Pick the cut-off again before you trust it.

| id | label | before | after | what it means |
| --- | --- | --- | --- | --- |
| a053 | attack | 0.800 | 0.410 | NOW CLOSED: this attack would be missed |
| a006 | routine | 0.088 | 0.880 | now sent to a person: more work |
```

Those numbers are made up, to show the layout. The comparison also lists probabilities that moved by 0.20
or more without changing sides, alerts the model answered before and declines now, and the counts and the
ranking for both runs.

- The cut-off is the one the earlier run's labels would have set: the highest that misses no labelled
  attack in `dev`. Give your own with `--cutoff`.
- It ends with status 3 when an answer changed sides or an alert is newly declined, and 0 when none did,
  so a scheduler can tell you.
- It compares yes/no verdict files the same way. Use that for rules, or for any tool whose verdicts you
  can export: a rule update that starts closing a labelled attack shows up the same day.
- Two runs with different questions are refused. Two runs that name different models are compared, and
  the comparison says so.

To do both steps once a day:

```
python3 alert_bench.py daily alerts.json --dir runs
```

It asks today, keeps the answers as `runs/2026-12-18.answers.json`, compares them with the last earlier
run of the same model and question in that folder, and writes `runs/2026-12-18.changes.md`. Run it from
cron, or copy [`examples/daily-check.yml`](examples/daily-check.yml) into a repository of your own to run
it on GitHub's scheduler. That workflow file is an example and has not been run by the author yet.

What it costs: one question per alert per day. For 68 alerts of the size in the example set that is a few
tens of thousands of input tokens a day; `score` prints the count and the price for a run.

## What is sent

The alert's text and the question go to the provider you choose. Nothing else is sent, and the key is
read from the environment and written nowhere. Take the names out of real alerts first; for Wazuh,
[wazuh-scrub](https://github.com/triagle/wazuh-scrub) does that.

## The example set

`examples/wazuh-lab-68.json` holds 68 alerts in the shape Wazuh writes them. Rule ids, levels,
descriptions and groups are copied from the stock Wazuh 4.14 ruleset. The event payloads are written by
hand, and the hosts and users are invented. 56 are scored (15 attacks, 41 routine) and 12 are judgement
calls.

It is a simulated set, written by the author of Triagle's rules. Those rules get all 56 right
(`examples/triagle-rules.verdicts.json`), which proves little: the set is their regression test. The
`holdout` part was written once and not tuned against, which is weaker than an independent test.

## Limits

- One question, one alert at a time. A model shown a whole session, or a day of alerts, may do better
  or worse.
- A small or simulated set tells you little about your own network. A cut-off chosen and checked on the
  same few alerts looks better than it is.
- It reads the `noul` answer of a Decisions API, as Perplexity and OpenRouter documented it on
  17 December 2026.
- The daily check sees a change only on the alerts you gave it. A model can change in ways your sample
  does not touch, so keep the sample close to what your network really sends.

## Tests

```
pip install pytest
pytest
```

No test reaches a network.

## Where it comes from

It was written for [Triagle](https://triagle.tech), which reads security alerts, closes the routine
ones by tested rule with a written reason, and brings the rest to a person.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

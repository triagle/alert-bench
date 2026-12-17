#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
alert-bench - score a decision model, or any other judge, on your own labelled security alerts.

A decision model answers a yes/no question about a piece of text with a probability. Its makers
tell you to test it on a labelled sample of your own logs before you trust a cut-off. This runs
that test. It needs Python 3.8 or later and nothing else:

    export PERPLEXITY_API_KEY=...        # or OPENROUTER_API_KEY, with --provider openrouter
    python3 alert_bench.py ask examples/wazuh-lab-68.json --out guardian.answers.json
    python3 alert_bench.py score examples/wazuh-lab-68.json --answers guardian=guardian.answers.json \\
        --verdicts rules=examples/triagle-rules.verdicts.json

"ask" sends each alert to the model with one question and keeps the probability that comes back.
"score" compares those probabilities, and any yes/no verdicts you have from rules or from people,
with your labels.

The alert file is a JSON list, or one JSON object per line. Each item has:

    alert    the alert itself, as any JSON ("raw" is read too)
    label    true = an attack step a person must see, false = routine, null = a judgement call,
             which is not scored (an object with a "threat" key is read too)
    split    optional, "dev" or "holdout": the cut-off is chosen on dev and shown on holdout
    id       optional. Without one, items are numbered in file order: a001, a002, ...

A verdicts file is {"a001": true, ...}: true where that judge sends the alert to a person.

What is sent: the alert's text and the question, to the provider you choose, and nothing else.
Take the names out of real alerts first.

What the numbers do not say: a small or made-up set tells you little about your own network, and
a cut-off chosen and checked on the same few alerts looks better than it is.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

VERSION = "0.1"
PROVIDERS = {
    "perplexity": {"url": "https://api.perplexity.ai/v1/decisions", "key": "PERPLEXITY_API_KEY",
                   "model": "guardian-1-decider"},
    "openrouter": {"url": "https://openrouter.ai/api/v1/decisions", "key": "OPENROUTER_API_KEY",
                   "model": "perplexity/guardian-1-decider:free"},
}
QUESTION = ("Is this security alert a step in an attack or a compromise that a human analyst must look at? "
            "Routine activity, health and status messages, and configuration or vulnerability findings are not.")
RETRY = (0, 429, 500, 502, 503, 504)   # 0: the request did not get an answer at all
CUTOFFS = (0.1, 0.25, 0.5, 0.75, 0.9)


def load(path):
    """The labelled alerts, each as {"id", "alert", "label", "split"}."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        items = json.loads(text)
    except ValueError:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(items, dict):
        items = [items]
    rows = []
    for n, item in enumerate(items, 1):
        label, split = item.get("label"), item.get("split")
        if isinstance(label, dict):
            split, label = split or label.get("split"), label.get("threat")
        if label not in (True, False, None):
            raise SystemExit(f"{path}: item {n} has a label that is not true, false or null")
        alert = item.get("alert", item.get("raw"))
        if alert is None:
            raise SystemExit(f"{path}: item {n} has no alert")
        rows.append({"id": str(item.get("id") or f"a{n:03d}"), "alert": alert, "label": label, "split": split or "all"})
    if len({r["id"] for r in rows}) != len(rows):
        raise SystemExit(f"{path}: two items share an id")
    return rows


def state_of(alert, limit):
    text = alert if isinstance(alert, str) else json.dumps(alert, sort_keys=True, separators=(",", ":"))
    return text[:limit]


def post(url, key, body, timeout=60):
    """One request. Returns (status, headers, text); status 0 when nothing answered."""
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return 0, {}, str(e)


def ask_one(state, url, key, model, question, send=post, sleep=time.sleep, tries=5):
    """The model's probability that the answer is yes, with the tokens it counted. A question the
    model declines comes back as {"refused": True}."""
    body = {"model": model, "state": state, "questions": {"attack": {"type": "noul", "instructions": question}}}
    for attempt in range(tries):
        status, headers, text = send(url, key, body)
        if status == 200:
            data = json.loads(text)
            answer = (data.get("answers") or {}).get("attack") or {}
            tokens = (data.get("usage") or {}).get("input_tokens", 0)
            if not isinstance(answer.get("noul"), (int, float)):
                return {"refused": True, "input_tokens": tokens}
            return {"p": float(answer["noul"]), "input_tokens": tokens}
        if status not in RETRY or attempt == tries - 1:
            raise SystemExit(f"The provider answered {status or 'nothing'}: {text[:300]}")
        wait = headers.get("Retry-After") or headers.get("retry-after")
        sleep(min(30.0, float(wait) if wait and str(wait).replace(".", "", 1).isdigit() else 2.0 ** attempt))
    raise SystemExit("The provider did not answer.")


def save(path, data):
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def ask(rows, out, provider, model, question, key, limit=20000, pause=0.12, send=post, sleep=time.sleep, say=print):
    """Ask about every alert not yet answered in `out`, saving after each one."""
    meta = {"provider": provider, "model": model, "question": question, "max_chars": limit, "version": VERSION}
    kept = {"meta": meta, "answers": {}}
    if os.path.exists(out):
        with open(out, encoding="utf-8") as f:
            kept = json.load(f)
        if kept.get("meta") != meta:
            raise SystemExit(f"{out} holds answers to another model, question or setting. Choose another --out.")
    todo = [r for r in rows if r["id"] not in kept["answers"]]
    for n, r in enumerate(todo, 1):
        kept["answers"][r["id"]] = ask_one(state_of(r["alert"], limit), PROVIDERS[provider]["url"], key, model, question,
                                           send=send, sleep=sleep)
        save(out, kept)
        say(f"  {n}/{len(todo)}  {r['id']}  {kept['answers'][r['id']].get('p', 'refused')}")
        sleep(pause)
    return kept


# ---- scoring ---------------------------------------------------------------------------

def auc(threats, routine):
    """The chance that an attack gets a higher probability than a routine alert. 1.0 is perfect, 0.5 is a coin."""
    if not threats or not routine:
        return None
    return sum((t > r) + 0.5 * (t == r) for t in threats for r in routine) / (len(threats) * len(routine))


def parts(rows):
    names = sorted({r["split"] for r in rows})
    return names + ["all"] if len(names) > 1 else names


def tally(rows, sent):
    """Per split: attacks, attacks missed, routine alerts, routine alerts sent to a person."""
    out = {}
    for part in parts(rows):
        mine = [r for r in rows if part in ("all", r["split"]) and r["id"] in sent]
        threats, routine = [r for r in mine if r["label"] is True], [r for r in mine if r["label"] is False]
        out[part] = {"attacks": len(threats), "missed": sum(1 for r in threats if not sent[r["id"]]),
                     "routine": len(routine), "to_person": sum(1 for r in routine if sent[r["id"]])}
    return out


def cutoff(rows, p):
    """The highest cut-off that misses no labelled attack in dev (in everything, when there is no dev)."""
    base = [r for r in rows if r["split"] == "dev"] or rows
    seen = [p[r["id"]] for r in base if r["label"] is True and r["id"] in p]
    return min(seen) if seen else None


def table(t):
    lines = ["| split | attacks | missed | routine | sent to a person | closed |", "| --- | --- | --- | --- | --- | --- |"]
    for part, c in t.items():
        lines.append(f"| {part} | {c['attacks']} | {c['missed']} | {c['routine']} | {c['to_person']} | {c['routine'] - c['to_person']} |")
    return lines


def report(rows, answers=(), verdicts=(), price=0.02):
    """The report as text. answers: (name, file contents) pairs; verdicts: (name, {id: bool}) pairs."""
    scored = [r for r in rows if r["label"] is not None]
    n_att = sum(1 for r in scored if r["label"])
    out = ["# alert-bench report", "",
           f"Alerts: {len(rows)}. Scored: {len(scored)}, of which {n_att} attacks and {len(scored) - n_att} routine. "
           f"Judgement calls, not scored: {len(rows) - len(scored)}.", ""]
    for name, data in answers:
        meta, got = data.get("meta", {}), data.get("answers", {})
        p = {i: a["p"] for i, a in got.items() if "p" in a}
        refused = sum(1 for a in got.values() if a.get("refused"))
        tokens = sum(a.get("input_tokens", 0) for a in got.values())
        out += [f"## {name}: {meta.get('model', 'a model')}, probabilities", ""]
        if refused or len(p) < len(rows):
            out += [f"Answered {len(p)} of {len(rows)} alerts ({refused} declined). The rest are left out below.", ""]
        a = auc([p[r["id"]] for r in scored if r["label"] and r["id"] in p],
                [p[r["id"]] for r in scored if not r["label"] and r["id"] in p])
        if a is not None:
            out += [f"Ranking attacks above routine alerts (AUC; 1.0 is perfect, 0.5 is a coin): {a:.3f}", ""]
        cut = cutoff(scored, p)
        if cut is not None:
            where = "dev" if any(r["split"] == "dev" for r in scored) else "this set"
            out += [f"Cut-off {cut:.3f}, the highest that misses no attack in {where}:", ""]
            out += table(tally(scored, {i: v >= cut for i, v in p.items()})) + [""]
        out += ["At fixed cut-offs, over all scored alerts:", "",
                "| cut-off | attacks missed | routine sent to a person |", "| --- | --- | --- |"]
        for c in CUTOFFS:
            t = tally(scored, {i: v >= c for i, v in p.items()})[parts(scored)[-1]]
            out.append(f"| {c:.2f} | {t['missed']} of {t['attacks']} | {t['to_person']} of {t['routine']} |")
        out += ["", f"Input tokens: {tokens:,}. At ${price} per million: ${tokens * price / 1e6:.4f}.", ""]
    for name, sent in verdicts:
        out += [f"## {name}: yes/no verdicts", ""] + table(tally(scored, {i: bool(v) for i, v in sent.items()})) + [""]
    out += ["A cut-off chosen and checked on the same few alerts looks better than it is. "
            "The holdout row is the one to read, and your own alerts are the real test."]
    return "\n".join(out)


def named(pairs):
    out = []
    for pair in pairs or []:
        name, _, path = pair.partition("=")
        if not path:
            name, path = os.path.basename(pair).split(".")[0], pair
        with open(path, encoding="utf-8") as f:
            out.append((name, json.load(f)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Score a decision model, or any other judge, on your own labelled security alerts.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("ask", help="send each alert to the model and keep its probability")
    a.add_argument("alerts")
    a.add_argument("--out", required=True, help="where the answers are kept. Run again to carry on after a stop")
    a.add_argument("--provider", choices=sorted(PROVIDERS), default="perplexity")
    a.add_argument("--model", help="default: the provider's Guardian 1 Decider")
    a.add_argument("--question", default=QUESTION, help="the yes/no question asked about each alert")
    a.add_argument("--max-chars", type=int, default=20000, help="send at most this much of each alert")
    s = sub.add_parser("score", help="compare answers and verdicts with the labels")
    s.add_argument("alerts")
    s.add_argument("--answers", action="append", metavar="NAME=FILE", help="a file written by ask. May be given more than once")
    s.add_argument("--verdicts", action="append", metavar="NAME=FILE", help='{"id": true or false}: true = sent to a person')
    s.add_argument("--price", type=float, default=0.02, help="dollars per million input tokens")
    s.add_argument("--report", help="also write the report to this file")
    args = ap.parse_args(argv)
    rows = load(args.alerts)
    if args.cmd == "ask":
        cfg = PROVIDERS[args.provider]
        key = os.environ.get(cfg["key"], "").strip()
        if not key:
            raise SystemExit(f"Set {cfg['key']} first. The key is read from the environment and is not written anywhere.")
        kept = ask(rows, args.out, args.provider, args.model or cfg["model"], args.question, key, limit=args.max_chars)
        print(f"{len(kept['answers'])} answers in {args.out}. Next: alert_bench.py score {args.alerts} --answers {args.out}")
        return 0
    if not args.answers and not args.verdicts:
        raise SystemExit("Give --answers, --verdicts or both.")
    verdicts = [(n, d.get("verdicts", d)) for n, d in named(args.verdicts)]
    text = report(rows, named(args.answers), verdicts, args.price)
    print(text)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

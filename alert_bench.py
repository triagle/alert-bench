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

A model behind an API can change without notice. Two more commands show the day it does:

    python3 alert_bench.py compare alerts.json --before monday.answers.json --after tuesday.answers.json
    python3 alert_bench.py daily alerts.json --dir runs        # ask today, compare with the last run

"compare" lists every alert whose answer changed sides at the cut-off, and ends with status 3 if
any did. "daily" is ask and compare in one command, for a scheduler to run once a day.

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
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

VERSION = "0.2"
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
MOVE = 0.2                             # a probability that moves this far is listed, even on the same side
CHANGED = 3                            # the exit status of compare and daily when an answer changed sides
SAME_RUN = ("provider", "model", "question", "max_chars")   # two runs are comparable when these match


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
    kept = {"meta": meta, "asked": _now(), "answers": {}}
    if os.path.exists(out):
        with open(out, encoding="utf-8") as f:
            kept = json.load(f)
        if not same_run(kept.get("meta"), meta):
            raise SystemExit(f"{out} holds answers to another model, question or setting. Choose another --out.")
    todo = [r for r in rows if r["id"] not in kept["answers"]]
    for n, r in enumerate(todo, 1):
        kept["answers"][r["id"]] = ask_one(state_of(r["alert"], limit), PROVIDERS[provider]["url"], key, model, question,
                                           send=send, sleep=sleep)
        save(out, kept)
        say(f"  {n}/{len(todo)}  {r['id']}  {kept['answers'][r['id']].get('p', 'refused')}")
        sleep(pause)
    return kept


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def same_run(a, b):
    """Were two sets of answers given to the same question, by the same model, under the same settings?"""
    a, b = a or {}, b or {}
    return all(a.get(k) == b.get(k) for k in SAME_RUN)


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


# ---- the daily check: did the judge change? -----------------------------------------------

def _run(data):
    """One run as ({id: probability or True/False}, ids it declined, its meta). A file written by
    ask holds probabilities; a verdicts file holds yes or no."""
    if isinstance(data.get("answers"), dict):
        got = data["answers"]
        return ({i: float(a["p"]) for i, a in got.items() if isinstance(a, dict) and "p" in a},
                {i for i, a in got.items() if isinstance(a, dict) and a.get("refused")}, data.get("meta") or {})
    flat = data.get("verdicts", data)
    return {str(i): bool(v) for i, v in flat.items() if isinstance(v, bool)}, set(), data.get("meta") or {}


def _sent(values, cut):
    return {i: (v if isinstance(v, bool) else v >= cut) for i, v in values.items()}


def _show(v):
    return ("to a person" if v else "closed") if isinstance(v, bool) else f"{v:.3f}"


def compare(rows, before, after, cut=None, move=MOVE):
    """What changed between two runs of one judge on the same alerts.

    Returns {"cut", "both", "only_before", "only_after", "flips", "moved", "declined", "answered",
    "tally": (before, after), "auc": (before, after), "changed"}. A flip is an alert that was on one
    side of the cut-off and is now on the other; "changed" is true when there is a flip, or an alert
    that was answered is now declined. Without a cut-off, the one the first run's labels would have
    set is used: the highest that misses no labelled attack in dev. With no labelled attack, 0.5."""
    p0, no0, _ = _run(before)
    p1, no1, _ = _run(after)
    label = {r["id"]: r["label"] for r in rows}
    scored = [r for r in rows if r["label"] is not None]
    probabilities = any(not isinstance(v, bool) for v in list(p0.values()) + list(p1.values()))
    if cut is None and probabilities:
        cut = cutoff(scored, {i: v for i, v in p0.items() if not isinstance(v, bool)})
    cut = 0.5 if cut is None else cut
    both = [r["id"] for r in rows if r["id"] in p0 and r["id"] in p1]
    s0, s1 = _sent(p0, cut), _sent(p1, cut)
    flips = [{"id": i, "label": label[i], "before": p0[i], "after": p1[i], "now": s1[i]} for i in both if s0[i] != s1[i]]
    flipped = {f["id"] for f in flips}
    moved = [{"id": i, "label": label[i], "before": p0[i], "after": p1[i]} for i in both
             if i not in flipped and not isinstance(p0[i], bool) and not isinstance(p1[i], bool)
             and abs(p1[i] - p0[i]) >= move]
    moved.sort(key=lambda m: -abs(m["after"] - m["before"]))
    order = {True: 0, False: 1, None: 2}                 # attacks first: a missed attack is the worst change
    flips.sort(key=lambda f: (order[f["label"]], f["now"], f["id"]))
    ids = {r["id"] for r in rows}
    declined = sorted(i for i in ids if i in p0 and i in no1)
    answered = sorted(i for i in ids if i in no0 and i in p1)
    shared = [r for r in scored if r["id"] in set(both)]
    count = lambda sent: tally(shared, sent)[parts(shared)[-1]] if shared else None
    rank = lambda p: auc([p[r["id"]] for r in scored if r["label"] and r["id"] in both],
                         [p[r["id"]] for r in scored if not r["label"] and r["id"] in both]) if probabilities else None
    return {"cut": cut, "probabilities": probabilities, "both": len(both),
            "only_before": sorted(i for i in ids if i in p0 and i not in p1 and i not in no1),
            "only_after": sorted(i for i in ids if i in p1 and i not in p0 and i not in no0),
            "flips": flips, "moved": moved, "declined": declined, "answered": answered, "move": move,
            "tally": (count(s0), count(s1)), "auc": (rank(p0), rank(p1)), "changed": bool(flips or declined)}


_KIND = {True: "attack", False: "routine", None: "judgement call"}


def _what(f):
    if f["label"] is True:
        return "now sent to a person" if f["now"] else "NOW CLOSED: this attack would be missed"
    if f["label"] is False:
        return "now sent to a person: more work" if f["now"] else "now closed"
    return "now sent to a person" if f["now"] else "now closed"


def changes(c, before=None, after=None, names=("before", "after")):
    """A comparison as text."""
    m0, m1 = (before or {}).get("meta") or {}, (after or {}).get("meta") or {}
    out = ["# alert-bench: what changed", ""]
    for name, data, meta in ((names[0], before or {}, m0), (names[1], after or {}, m1)):
        said = ", ".join(x for x in (meta.get("model"), f"asked {data['asked']}" if data.get("asked") else "") if x)
        out.append(f"- {name}: {said or 'yes/no verdicts'}")
    out.append("")
    if m0.get("model") != m1.get("model") and (m0 or m1):
        out += ["The two runs name different models. Read every line below as a change of model.", ""]
    head = (f"Alerts answered in both runs: {c['both']}. Cut-off: {c['cut']:.3f}." if c["probabilities"]
            else f"Alerts answered in both runs: {c['both']}.")
    out += [head, ""]
    if not c["changed"]:
        out += ["**No answer changed sides.**" + (f" {len(c['moved'])} moved by {c['move']:.2f} or more on the same side."
                                                  if c["moved"] else ""), ""]
    else:
        missed = sum(1 for f in c["flips"] if f["label"] is True and not f["now"])
        say = f"**{len(c['flips'])} answer{'' if len(c['flips']) == 1 else 's'} changed sides.**"
        if missed:
            say += f" {missed} labelled attack{' is' if missed == 1 else 's are'} now closed."
        if c["declined"]:
            say += f" {len(c['declined'])} alert{' is' if len(c['declined']) == 1 else 's are'} now declined."
        out += [say + " Pick the cut-off again before you trust it.", ""]
    if c["flips"]:
        out += ["## Changed sides", "", "| id | label | before | after | what it means |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {f['id']} | {_KIND[f['label']]} | {_show(f['before'])} | {_show(f['after'])} | {_what(f)} |" for f in c["flips"]]
        out.append("")
    if c["declined"] or c["answered"]:
        out += ["## Declined", ""]
        if c["declined"]:
            out.append(f"Answered before, declined now: {', '.join(c['declined'])}.")
        if c["answered"]:
            out.append(f"Declined before, answered now: {', '.join(c['answered'])}.")
        out.append("")
    if c["moved"]:
        out += [f"## Moved by {c['move']:.2f} or more, same side", "", "| id | label | before | after |", "| --- | --- | --- | --- |"]
        out += [f"| {m['id']} | {_KIND[m['label']]} | {m['before']:.3f} | {m['after']:.3f} |" for m in c["moved"][:50]]
        if len(c["moved"]) > 50:
            out.append(f"And {len(c['moved']) - 50} more.")
        out.append("")
    t0, t1 = c["tally"]
    if t0 and t1:
        out += ["## The counts", "", "| | attacks missed | routine sent to a person |", "| --- | --- | --- |",
                f"| {names[0]} | {t0['missed']} of {t0['attacks']} | {t0['to_person']} of {t0['routine']} |",
                f"| {names[1]} | {t1['missed']} of {t1['attacks']} | {t1['to_person']} of {t1['routine']} |", ""]
    a0, a1 = c["auc"]
    if a0 is not None and a1 is not None:
        out += [f"Ranking attacks above routine alerts (AUC): {a0:.3f} {names[0]}, {a1:.3f} {names[1]}.", ""]
    if c["only_before"] or c["only_after"]:
        out += [f"Not in both runs, and left out: {len(c['only_before'])} only {names[0]}, {len(c['only_after'])} only {names[1]}.", ""]
    out.append("A probability moves a little from run to run. What matters is an alert that changes sides at the cut-off "
               "you use, and most of all a labelled attack that is now closed.")
    return "\n".join(out)


_DAY = re.compile(r"^(\d{4}-\d{2}-\d{2})\.answers\.json$")


def last_run(folder, day, meta):
    """The newest earlier day's answers in `folder` that were given to the same question by the same
    model. Returns (day, file contents), or (None, None)."""
    days = sorted((m.group(1) for m in map(_DAY.match, os.listdir(folder)) if m), reverse=True)
    for d in days:
        if d >= day:
            continue
        try:
            with open(os.path.join(folder, d + ".answers.json"), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if same_run(data.get("meta"), meta):
            return d, data
    return None, None


def daily(rows, folder, provider, model, question, key, limit=20000, cut=None, move=MOVE, day=None, send=post,
          sleep=time.sleep, say=print, pause=0.12):
    """Ask today, keep the answers under today's date, and compare them with the last earlier run.
    Returns (exit status, text). The status is CHANGED when an answer changed sides."""
    day = day or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    os.makedirs(folder, exist_ok=True)
    out = os.path.join(folder, day + ".answers.json")
    today = ask(rows, out, provider, model, question, key, limit=limit, pause=pause, send=send, sleep=sleep, say=say)
    earlier, before = last_run(folder, day, today["meta"])
    if not before:
        text = (f"# alert-bench: {day}\n\nFirst run for this model and question: {len(today['answers'])} answers kept in "
                f"{out}. There is nothing to compare with yet. Run it again tomorrow.")
        status = 0
    else:
        c = compare(rows, before, today, cut=cut, move=move)
        text = changes(c, before, today, names=(earlier, day))
        status = CHANGED if c["changed"] else 0
    with open(os.path.join(folder, day + ".changes.md"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return status, text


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
    c = sub.add_parser("compare", help="what changed between two runs of the same judge")
    c.add_argument("alerts")
    c.add_argument("--before", required=True, help="the earlier run: a file written by ask, or a verdicts file")
    c.add_argument("--after", required=True, help="the later run")
    c.add_argument("--cutoff", type=float, help="default: the highest that misses no labelled attack in dev, in the earlier run")
    c.add_argument("--move", type=float, default=MOVE, help="also list a probability that moved this far on the same side")
    c.add_argument("--report", help="also write the comparison to this file")
    d = sub.add_parser("daily", help="ask today, and compare with the last earlier run in a folder")
    d.add_argument("alerts")
    d.add_argument("--dir", required=True, help="the folder that holds one answers file a day")
    d.add_argument("--provider", choices=sorted(PROVIDERS), default="perplexity")
    d.add_argument("--model", help="default: the provider's Guardian 1 Decider")
    d.add_argument("--question", default=QUESTION)
    d.add_argument("--max-chars", type=int, default=20000)
    d.add_argument("--cutoff", type=float, help="default: the one the earlier run's labels would have set")
    d.add_argument("--move", type=float, default=MOVE)
    args = ap.parse_args(argv)
    rows = load(args.alerts)
    if args.cmd in ("ask", "daily"):
        cfg = PROVIDERS[args.provider]
        key = os.environ.get(cfg["key"], "").strip()
        if not key:
            raise SystemExit(f"Set {cfg['key']} first. The key is read from the environment and is not written anywhere.")
    if args.cmd == "ask":
        kept = ask(rows, args.out, args.provider, args.model or cfg["model"], args.question, key, limit=args.max_chars)
        print(f"{len(kept['answers'])} answers in {args.out}. Next: alert_bench.py score {args.alerts} --answers {args.out}")
        return 0
    if args.cmd == "daily":
        status, text = daily(rows, args.dir, args.provider, args.model or cfg["model"], args.question, key,
                             limit=args.max_chars, cut=args.cutoff, move=args.move)
        print(text)
        return status
    if args.cmd == "compare":
        (_, before), (_, after) = named([args.before])[0], named([args.after])[0]
        m0, m1 = before.get("meta") or {}, after.get("meta") or {}
        for k in ("question", "max_chars"):
            if m0 and m1 and m0.get(k) != m1.get(k):
                raise SystemExit(f"The two runs differ in {k.replace('_', ' ')}, so their answers cannot be compared.")
        cmp_ = compare(rows, before, after, cut=args.cutoff, move=args.move)
        if not cmp_["both"]:
            raise SystemExit("No alert is answered in both runs.")
        text = changes(cmp_, before, after)
        print(text)
        if args.report:
            with open(args.report, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        return CHANGED if cmp_["changed"] else 0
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

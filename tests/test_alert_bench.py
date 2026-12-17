"""alert_bench.py: what is sent, what is kept, and how the labels are scored.

No test here reaches a network: the sender is replaced. Run with:  pip install pytest && pytest
"""
import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("alert_bench", os.path.join(ROOT, "alert_bench.py"))
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


def ok(p, tokens=100):
    return 200, {}, json.dumps({"model": "m", "answers": {"attack": {"type": "noul", "noul": p}},
                                "usage": {"input_tokens": tokens, "output_tokens": 1}})


def write(path, items, lines=False):
    with open(path, "w") as f:
        f.write("\n".join(json.dumps(i) for i in items) if lines else json.dumps(items))
    return str(path)


ALERTS = [
    {"id": "t1", "alert": {"rule": "lsass read"}, "label": True, "split": "dev"},
    {"id": "t2", "alert": {"rule": "new admin"}, "label": True, "split": "holdout"},
    {"id": "r1", "alert": {"rule": "logon"}, "label": False, "split": "dev"},
    {"id": "r2", "alert": {"rule": "agent started"}, "label": False, "split": "dev"},
    {"id": "r3", "alert": {"rule": "port opened"}, "label": False, "split": "holdout"},
    {"id": "j1", "alert": {"rule": "one failed login"}, "label": None, "split": "dev"},
]
P = {"t1": 0.8, "t2": 0.4, "r1": 0.1, "r2": 0.85, "r3": 0.6, "j1": 0.5}


def test_both_file_shapes_and_both_label_shapes_are_read(tmp_path):
    a = bench.load(write(tmp_path / "a.json", ALERTS))
    b = bench.load(write(tmp_path / "b.jsonl", [
        {"raw": {"x": 1}, "label": {"threat": True, "split": "holdout"}},
        {"raw": {"x": 2}, "label": {"threat": None}}], lines=True))
    assert [r["id"] for r in a] == ["t1", "t2", "r1", "r2", "r3", "j1"] and a[1]["split"] == "holdout"
    assert b == [{"id": "a001", "alert": {"x": 1}, "label": True, "split": "holdout"},
                 {"id": "a002", "alert": {"x": 2}, "label": None, "split": "all"}]


@pytest.mark.parametrize("bad", [[{"alert": {}, "label": "yes"}], [{"label": True}],
                                 [{"id": "x", "alert": {}, "label": True}, {"id": "x", "alert": {}, "label": False}]])
def test_a_file_that_cannot_be_scored_is_refused(tmp_path, bad):
    with pytest.raises(SystemExit):
        bench.load(write(tmp_path / "bad.json", bad))


def test_the_request_is_the_documented_one_and_carries_nothing_else():
    seen = []

    def send(url, key, body):
        seen.append((url, key, body))
        return ok(0.93, tokens=211)

    got = bench.ask_one('{"a":1}', "https://example.test/v1/decisions", "KEY", "guardian-1-decider", "Is it an attack?", send=send)
    assert got == {"p": 0.93, "input_tokens": 211}
    url, key, body = seen[0]
    assert key == "KEY" and url.endswith("/v1/decisions")
    assert body == {"model": "guardian-1-decider", "state": '{"a":1}',
                    "questions": {"attack": {"type": "noul", "instructions": "Is it an attack?"}}}


def test_a_busy_provider_is_waited_for_and_a_refusal_stops_the_run():
    waits, answers = [], [(429, {"Retry-After": "3"}, "{}"), (503, {}, ""), (0, {}, "timed out"), ok(0.2)]
    got = bench.ask_one("s", "u", "k", "m", "q", send=lambda *a: answers.pop(0), sleep=waits.append)
    assert got["p"] == 0.2 and waits == [3.0, 2.0, 4.0], "Retry-After is used when given, then doubling waits"
    with pytest.raises(SystemExit) as stop:
        bench.ask_one("s", "u", "k", "m", "q", send=lambda *a: (401, {}, '{"error":{"type":"invalid_api_key"}}'), sleep=waits.append)
    assert "401" in str(stop.value)
    with pytest.raises(SystemExit):
        bench.ask_one("s", "u", "k", "m", "q", send=lambda *a: (503, {}, ""), sleep=waits.append, tries=2)


def test_a_declined_question_is_kept_as_declined():
    declined = (200, {}, json.dumps({"answers": {"attack": {"type": "refusal"}}, "usage": {"input_tokens": 9}}))
    assert bench.ask_one("s", "u", "k", "m", "q", send=lambda *a: declined) == {"refused": True, "input_tokens": 9}


def test_a_stopped_run_carries_on_and_does_not_ask_twice(tmp_path):
    rows, out, asked = bench.load(write(tmp_path / "a.json", ALERTS)), str(tmp_path / "ans.json"), []

    def send(url, key, body):
        asked.append(body["state"])
        if len(asked) == 3:
            return 401, {}, "key revoked"
        return ok(0.5)

    quiet = dict(send=send, sleep=lambda s: None, say=lambda s: None)
    with pytest.raises(SystemExit):
        bench.ask(rows, out, "perplexity", "m", "q", "k", **quiet)
    assert len(json.load(open(out))["answers"]) == 2, "what was answered before the stop is on disk"
    kept = bench.ask(rows, out, "perplexity", "m", "q", "k", **quiet)
    assert len(kept["answers"]) == 6 and len(asked) == 7, "the two answered alerts were not sent again"
    assert asked[0] == '{"rule":"lsass read"}', "the alert is sent as compact JSON"
    with pytest.raises(SystemExit):
        bench.ask(rows, out, "perplexity", "m", "another question", "k", **quiet)


def test_a_long_alert_is_cut_to_the_limit(tmp_path):
    rows, sent = bench.load(write(tmp_path / "a.json", [{"alert": "x" * 500, "label": True}])), []
    bench.ask(rows, str(tmp_path / "o.json"), "perplexity", "m", "q", "k", limit=40,
              send=lambda u, k, b: sent.append(b["state"]) or ok(0.5), sleep=lambda s: None, say=lambda s: None)
    assert sent == ["x" * 40]


def test_ranking_cut_off_and_counts(tmp_path):
    rows = bench.load(write(tmp_path / "a.json", ALERTS))
    scored = [r for r in rows if r["label"] is not None]
    # attacks 0.8 and 0.4 against routine 0.1, 0.85 and 0.6: three of six pairs are ranked right
    assert bench.auc([0.8, 0.4], [0.1, 0.85, 0.6]) == 0.5
    assert bench.auc([0.9], [0.9]) == 0.5 and bench.auc([], [0.1]) is None
    assert bench.cutoff(scored, P) == 0.8, "chosen on dev alone: the one dev attack scored 0.8"
    t = bench.tally(scored, {i: v >= 0.8 for i, v in P.items()})
    assert t["dev"] == {"attacks": 1, "missed": 0, "routine": 2, "to_person": 1}
    assert t["holdout"] == {"attacks": 1, "missed": 1, "routine": 1, "to_person": 0}, "the holdout attack scored 0.4 and is missed"
    assert t["all"] == {"attacks": 2, "missed": 1, "routine": 3, "to_person": 1}
    no_split = [dict(r, split="all") for r in scored]
    assert bench.cutoff(no_split, P) == 0.4 and list(bench.tally(no_split, {i: True for i in P})) == ["all"]


def test_the_report_from_the_command_line(tmp_path, capsys):
    alerts = write(tmp_path / "a.json", ALERTS)
    answers = {"meta": {"model": "guardian-1-decider"}, "answers": {i: {"p": p, "input_tokens": 1000} for i, p in P.items()}}
    answers["answers"]["j1"] = {"refused": True, "input_tokens": 1000}
    write(tmp_path / "g.answers.json", answers)
    write(tmp_path / "rules.json", {"t1": True, "t2": True, "r1": False, "r2": False, "r3": True, "j1": True})
    out = str(tmp_path / "report.md")
    assert bench.main(["score", alerts, "--answers", f"guardian={tmp_path / 'g.answers.json'}",
                       "--verdicts", f"rules={tmp_path / 'rules.json'}", "--report", out]) == 0
    said = capsys.readouterr().out
    assert said.strip() == open(out).read().strip()
    assert "Alerts: 6. Scored: 5, of which 2 attacks and 3 routine. Judgement calls, not scored: 1." in said
    assert "## guardian: guardian-1-decider, probabilities" in said and "Answered 5 of 6 alerts (1 declined)" in said
    assert "(AUC; 1.0 is perfect, 0.5 is a coin): 0.500" in said and "Cut-off 0.800, the highest that misses no attack in dev:" in said
    assert "| holdout | 1 | 1 | 1 | 0 | 1 |" in said, "the model at its dev cut-off: the holdout attack missed"
    assert "| 0.50 | 1 of 2 | 2 of 3 |" in said
    assert "Input tokens: 6,000. At $0.02 per million: $0.0001." in said
    assert "## rules: yes/no verdicts" in said and "| all | 2 | 0 | 3 | 1 | 2 |" in said, "the judgement call is not counted"
    with pytest.raises(SystemExit):
        bench.main(["score", alerts])


def test_ask_needs_a_key_and_says_which(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit) as stop:
        bench.main(["ask", write(tmp_path / "a.json", ALERTS), "--out", str(tmp_path / "o.json"), "--provider", "openrouter"])
    assert "OPENROUTER_API_KEY" in str(stop.value)
    assert bench.PROVIDERS["perplexity"]["url"] == "https://api.perplexity.ai/v1/decisions"
    assert bench.PROVIDERS["openrouter"]["url"] == "https://openrouter.ai/api/v1/decisions"


# ---- the daily check: did the judge change? -----------------------------------------------

def answers(p, declined=(), model="m", question=None, asked=None):
    got = {i: {"p": v, "input_tokens": 10} for i, v in p.items()}
    got.update({i: {"refused": True, "input_tokens": 10} for i in declined})
    data = {"meta": {"provider": "perplexity", "model": model, "question": question or bench.QUESTION, "max_chars": 20000,
                     "version": bench.VERSION}, "answers": got}
    if asked:
        data["asked"] = asked
    return data


ROWS = [{"id": r["id"], "alert": r["alert"], "label": r["label"], "split": r["split"]} for r in ALERTS]


def test_two_runs_that_agree_change_nothing():
    c = bench.compare(ROWS, answers(P), answers({**P, "r1": 0.14}))
    assert c["changed"] is False and c["flips"] == [] and c["moved"] == [] and c["both"] == 6
    assert c["cut"] == 0.8                                    # what the first run's dev labels would have set
    text = bench.changes(c, answers(P), answers(P))
    assert "**No answer changed sides.**" in text and "## Changed sides" not in text


def test_an_attack_that_falls_below_the_cut_off_is_the_first_line():
    after = {**P, "t1": 0.31, "r1": 0.95, "j1": 0.9}
    c = bench.compare(ROWS, answers(P, asked="2026-12-17T03:00:00Z"), answers(after, asked="2026-12-18T03:00:00Z"))
    assert c["changed"] is True
    assert [(f["id"], f["now"]) for f in c["flips"]] == [("t1", False), ("r1", True), ("j1", True)]
    assert c["tally"][0]["missed"] == 1 and c["tally"][1]["missed"] == 2     # t2 was already under the cut-off
    text = bench.changes(c, answers(P, asked="2026-12-17T03:00:00Z"), answers(after, asked="2026-12-18T03:00:00Z"))
    assert "**3 answers changed sides.** 1 labelled attack is now closed." in text
    assert "| t1 | attack | 0.800 | 0.310 | NOW CLOSED: this attack would be missed |" in text
    assert "| r1 | routine | 0.100 | 0.950 | now sent to a person: more work |" in text
    assert "asked 2026-12-17T03:00:00Z" in text and "| before | 1 of 2 | 1 of 3 |" in text and "| after | 2 of 2 | 2 of 3 |" in text


def test_a_big_move_on_the_same_side_is_listed_and_is_not_a_change():
    c = bench.compare(ROWS, answers(P), answers({**P, "r1": 0.45, "r3": 0.65}), cut=0.5)
    assert c["changed"] is False and [m["id"] for m in c["moved"]] == ["r1"]
    assert "1 moved by 0.20 or more on the same side." in bench.changes(c)
    assert bench.compare(ROWS, answers(P), answers({**P, "r1": 0.45}), cut=0.5, move=0.5)["moved"] == []


def test_an_alert_the_model_now_declines_is_a_change():
    later = {k: v for k, v in P.items() if k != "r2"}
    c = bench.compare(ROWS, answers(P), answers(later, declined=["r2"]), cut=0.5)
    assert c["changed"] is True and c["declined"] == ["r2"] and c["both"] == 5 and c["only_before"] == []
    assert "Answered before, declined now: r2." in bench.changes(c)
    back = bench.compare(ROWS, answers(later, declined=["r2"]), answers(P), cut=0.5)
    assert back["changed"] is False and back["answered"] == ["r2"]


def test_an_alert_missing_from_one_run_is_counted_and_left_out():
    c = bench.compare(ROWS, answers(P), answers({k: v for k, v in P.items() if k != "t2"}), cut=0.5)
    assert c["both"] == 5 and c["only_before"] == ["t2"] and c["changed"] is False
    assert "1 only before, 0 only after" in bench.changes(c)


def test_yes_or_no_verdicts_are_compared_the_same_way():
    v0 = {"t1": True, "t2": True, "r1": False, "r2": False, "r3": False, "j1": True}
    v1 = {**v0, "t2": False}
    c = bench.compare(ROWS, v0, {"verdicts": v1})
    assert c["changed"] and c["probabilities"] is False and c["auc"] == (None, None)
    text = bench.changes(c)
    assert "| t2 | attack | to a person | closed | NOW CLOSED: this attack would be missed |" in text
    assert "Cut-off" not in text


def test_compare_from_the_command_line_ends_with_3_on_a_change(tmp_path, capsys):
    alerts = write(tmp_path / "a.json", ALERTS)
    for name, data in (("mon", answers(P)), ("tue", answers({**P, "t1": 0.2})), ("same", answers(P)),
                       ("other", answers(P, question="Another question?"))):
        with open(tmp_path / f"{name}.answers.json", "w") as f:
            json.dump(data, f)
    run = lambda b, a, *more: bench.main(["compare", alerts, "--before", str(tmp_path / f"{b}.answers.json"),
                                          "--after", str(tmp_path / f"{a}.answers.json"), *more])
    assert run("mon", "same") == 0
    assert "No answer changed sides" in capsys.readouterr().out
    assert run("mon", "tue", "--report", str(tmp_path / "c.md")) == bench.CHANGED == 3
    assert "NOW CLOSED" in capsys.readouterr().out and "NOW CLOSED" in open(tmp_path / "c.md").read()
    assert run("mon", "tue", "--cutoff", "0.1") == 0          # at a low cut-off the same move changes no side
    capsys.readouterr()
    with pytest.raises(SystemExit) as stop:
        run("mon", "other")
    assert "differ in question" in str(stop.value)


def _sender(p):
    def send(url, key, body):
        rule = json.loads(body["state"])["rule"]
        ident = next(a["id"] for a in ALERTS if a["alert"]["rule"] == rule)
        return ok(p[ident])
    return send


def test_daily_keeps_a_file_a_day_and_compares_with_the_last_one(tmp_path):
    folder, quiet = str(tmp_path / "runs"), dict(sleep=lambda s: None, say=lambda *a: None)
    go = lambda day, p, model="m": bench.daily(ROWS, folder, "perplexity", model, bench.QUESTION, "k", day=day,
                                               send=_sender(p), **quiet)
    status, text = go("2026-12-17", P)
    assert status == 0 and "First run" in text and "nothing to compare with yet" in text
    status, text = go("2026-12-18", P)
    assert status == 0 and "**No answer changed sides.**" in text and "- 2026-12-17: m, asked " in text
    status, text = go("2026-12-19", P, model="another")       # a run of another model is not this model's history
    assert status == 0 and "First run" in text
    status, text = go("2026-12-20", {**P, "t1": 0.1})
    assert status == bench.CHANGED and "- 2026-12-18: m" in text and "NOW CLOSED" in text
    kept = sorted(os.listdir(folder))
    assert kept == [f"2026-12-{d}.{kind}" for d in (17, 18, 19, 20) for kind in ("answers.json", "changes.md")]
    assert "NOW CLOSED" in open(os.path.join(folder, "2026-12-20.changes.md")).read()


def test_daily_run_twice_on_one_day_asks_once(tmp_path):
    asked = []

    def send(url, key, body):
        asked.append(1)
        return ok(0.5)
    for _ in range(2):
        bench.daily(ROWS, str(tmp_path), "perplexity", "m", bench.QUESTION, "k", day="2026-12-17", send=send,
                    sleep=lambda s: None, say=lambda *a: None)
    assert len(asked) == len(ROWS)


def test_a_run_says_when_it_was_asked_and_an_older_file_can_be_carried_on(tmp_path):
    out = str(tmp_path / "x.answers.json")
    old = answers({"t1": 0.8})
    old["meta"]["version"] = "0.1"                             # written by the first release
    with open(out, "w") as f:
        json.dump(old, f)
    kept = bench.ask(ROWS, out, "perplexity", "m", bench.QUESTION, "k", send=_sender(P), sleep=lambda s: None, say=lambda *a: None)
    assert len(kept["answers"]) == 6
    fresh = bench.ask(ROWS, str(tmp_path / "y.answers.json"), "perplexity", "m", bench.QUESTION, "k", send=_sender(P),
                      sleep=lambda s: None, say=lambda *a: None)
    assert fresh["asked"].endswith("Z") and len(fresh["asked"]) == 20


def test_daily_from_the_command_line_needs_a_key(tmp_path, monkeypatch):
    monkeypatch.delenv("PERPLEXITY_API_KEY", raising=False)
    with pytest.raises(SystemExit) as stop:
        bench.main(["daily", write(tmp_path / "a.json", ALERTS), "--dir", str(tmp_path / "runs")])
    assert "PERPLEXITY_API_KEY" in str(stop.value) and not os.path.exists(tmp_path / "runs")

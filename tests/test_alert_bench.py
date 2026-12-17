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

"""wazuh_noise.py: the counts are right, and nothing is said that the counts do not support.

Every alert here is made up. Run with:  pip install pytest && pytest
"""
import gzip
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("wazuh_noise", os.path.join(ROOT, "wazuh_noise.py"))
noise = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(noise)


def alert(rule, level, says, machine, second, day=7):
    return {"timestamp": f"2026-12-{day:02d}T10:{second // 60:02d}:{second % 60:02d}.000+0000",
            "rule": {"id": str(rule), "level": level, "description": says}, "agent": {"id": "001", "name": machine}}


def day_of_alerts():
    """100 alerts: rule 60106 makes 60 (50 of them from WEB-1, ten seconds apart), 5710 makes 30 across
    three machines ten minutes apart, and ten rules fire once each."""
    rows = [alert(60106, 3, "Windows Logon Success", "WEB-1", s * 10) for s in range(50)]
    rows += [alert(60106, 3, "Windows Logon Success", "FIN-2", 600 + s * 200) for s in range(10)]
    rows += [alert(5710, 5, "sshd: Attempt to login using a non-existent user", ("DB-1", "DB-2", "DB-3")[s % 3], s * 100) for s in range(30)]
    rows += [alert(92000 + s, 12, f"Rare thing {s}", "FIN-2", 3000 + s) for s in range(10)]
    return rows


def write(path, rows):
    with open(path, "w") as f:
        f.write("\n".join(json.dumps(r) for r in rows) + "\n")
    return str(path)


def test_the_counts():
    n = noise.count(day_of_alerts())
    assert n["alerts"] == 100 and n["rules_fired"] == 12 and n["rules_for"] == {50: 1, 80: 2, 95: 7}
    assert [(r["id"], r["alerts"]) for r in n["rules"][:2]] == [("60106", 60), ("5710", 30)]
    assert n["pairs"][0] == {"machine": "WEB-1", "rule": "60106", "alerts": 50}
    assert n["machines"][0] == {"name": "WEB-1", "alerts": 50} and n["levels"][0] == {"level": 12, "alerts": 10}
    # WEB-1's fifty are ten seconds apart: 49 follow one inside a minute. Nothing else repeats that fast.
    assert n["repeats"] == 49 and n["rules"][0]["repeats"] == 49 and n["rules"][1]["repeats"] == 0
    assert noise.count(day_of_alerts(), repeat_seconds=5)["repeats"] == 0
    assert sum(n["hours"]) == 100 and n["hours"][10] == 100


def test_what_to_look_at_first_gives_its_reason_and_only_for_big_rules():
    looks = noise.first_look(noise.count(day_of_alerts()))
    assert [r["id"] for r, _ in looks] == ["60106", "5710"]
    logon, ssh = looks[0][1], looks[1][1]
    assert any("83.3% of it comes from one machine, WEB-1" in w for w in logon)
    assert any("81.7% of it is the same alert again within 60 seconds" in w for w in logon)
    assert any("it is level 3" in w for w in logon)
    assert ssh == ["it is level 5: ask whether alerts below your queue's level should reach it at all"]


def test_the_report_reads_right_and_promises_nothing(tmp_path, capsys):
    path = write(tmp_path / "alerts-day.json", day_of_alerts() + [{"not": "an alert"}])
    with open(path, "a") as f:
        f.write("{broken\n")
    assert noise.main([path, "--out", str(tmp_path / "r.md"), "--json", str(tmp_path / "n.json")]) == 0
    said = capsys.readouterr().out
    assert said.strip() == open(tmp_path / "r.md").read().strip()
    assert "File: alerts-day.json. Alerts read: 100. Lines that could not be read: 2." in said
    assert "12 rules fired. 1 of them makes half of the alerts, 2 make 80% and 7 make 95%." in said
    assert "| 60106 | 3 | Windows Logon Success | 60 | 60.0% | 60.0% |" in said
    assert "| 5710 | 5 | sshd: Attempt to login using a non-existent user | 30 | 30.0% | 90.0% |" in said
    assert "| WEB-1 | 60106 | 50 | 50.0% | 83.3% |" in said
    assert "These are places to look, not rules to switch off." in said
    assert "It does not say which alerts are safe to close" in said
    assert json.load(open(tmp_path / "n.json"))["alerts"] == 100


def test_names_can_be_left_out_of_a_report_that_is_shared(tmp_path, capsys):
    path = write(tmp_path / "a.json", day_of_alerts())
    noise.main([path, "--hide-names"])
    said = capsys.readouterr().out
    assert "machine-1" in said and not any(name in said for name in ("WEB-1", "FIN-2", "DB-1"))


def test_a_rotated_file_a_list_and_an_empty_file(tmp_path, capsys):
    rows = day_of_alerts()
    gz = str(tmp_path / "ossec-alerts-08.json.gz")
    with gzip.open(gz, "wt") as f:
        f.write("\n".join(json.dumps(r) for r in rows))
    assert len(noise.read(gz)[0]) == 100
    as_list = tmp_path / "list.json"
    as_list.write_text(json.dumps(rows))
    assert len(noise.read(str(as_list))[0]) == 100
    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert noise.main([str(empty)]) == 1 and "No Wazuh alerts were found" in capsys.readouterr().out
    try:
        noise.main([str(tmp_path / "missing.json")])
    except SystemExit as stop:
        assert "Could not read" in str(stop)
    else:
        raise AssertionError("a missing file should stop the run")


def test_times_without_a_zone_and_alerts_without_a_time_still_count():
    rows = [{"timestamp": "2026-12-07T10:00:00", "rule": {"id": "1", "level": "x"}, "agent": {"id": "007"}},
            {"rule": {"id": "1", "level": 3, "description": "No time"}}]
    n = noise.count(rows)
    assert n["alerts"] == 2 and n["timed"] == 1 and {m["name"] for m in n["machines"]} == {"007", "unknown"}
    assert noise.when("2026-12-07T10:00:00Z") and noise.when("nonsense") is None
    assert "One machine, one rule" in noise.report(n)

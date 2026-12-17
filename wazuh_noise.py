#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
wazuh-noise - where the alert noise in a Wazuh alert file comes from.

Run it on the Wazuh server, on a copy of a day's alerts. It needs Python 3.8 or later and nothing else,
it reads the file where it is, and it sends nothing anywhere:

    sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts-day.json
    python3 wazuh_noise.py ~/alerts-day.json

It prints a report: how few rules make most of the alerts, which machine makes a rule noisy, how much of
the volume is the same alert repeating, and which rules to look at first. A rotated file such as
ossec-alerts-08.json.gz is read too.

    --top N          how many rules, machines and pairs to list (default 15)
    --hide-names     show machines as machine-1, machine-2, ... so the report can be shared
    --repeat-seconds how close two alerts of one rule on one machine must be to count as a repeat (default 60)
    --out FILE       also write the report to this file
    --json FILE      also write the numbers as JSON

What it does not do: it does not say which alerts are safe to close. A noisy rule can still carry the one
alert that matters. It counts; a person, or a tool that reads each alert, decides.
"""
import argparse
import collections
import datetime
import gzip
import json
import sys

VERSION = "0.1"
_FORMATS = ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S")


def when(text):
    """A Wazuh timestamp as a datetime, or None."""
    text = str(text or "").strip().replace("Z", "+0000")
    for fmt in _FORMATS:
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def read(path):
    """The alerts in a file, and how many lines could not be read. One JSON object per line, as Wazuh
    writes them; a JSON list is read too."""
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        text = f.read()
    alerts, skipped = [], 0
    if text.lstrip().startswith("["):
        try:
            return [a for a in json.loads(text) if isinstance(a, dict)], 0
        except ValueError:
            pass
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            a = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if isinstance(a, dict) and isinstance(a.get("rule"), dict):
            alerts.append(a)
        else:
            skipped += 1
    return alerts, skipped


def count(alerts, repeat_seconds=60, hide_names=False):
    """Every number the report shows."""
    total = len(alerts)
    rules, machines, pairs, levels, hours = (collections.Counter() for _ in range(5))
    said, level_of, last_seen, repeats = {}, {}, {}, collections.Counter()
    times, alias = [], {}
    for a in alerts:
        rule = a.get("rule") or {}
        rid = str(rule.get("id") or "?")
        agent = a.get("agent") if isinstance(a.get("agent"), dict) else {}
        name = str(agent.get("name") or agent.get("id") or "unknown")
        if hide_names:
            name = alias.setdefault(name, f"machine-{len(alias) + 1}")
        said.setdefault(rid, str(rule.get("description") or ""))
        try:
            level = int(rule.get("level"))
        except (TypeError, ValueError):
            level = -1
        level_of[rid] = level
        rules[rid] += 1
        machines[name] += 1
        pairs[(name, rid)] += 1
        levels[level] += 1
        t = when(a.get("timestamp"))
        if t is not None:
            stamp = t.timestamp() if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc).timestamp()
            times.append(stamp)
            hours[t.hour] += 1
            before = last_seen.get((name, rid))
            if before is not None and 0 <= stamp - before <= repeat_seconds:
                repeats[rid] += 1
            last_seen[(name, rid)] = stamp
    ranked = rules.most_common()
    running, reach = 0, {}
    for n, (_, c) in enumerate(ranked, 1):
        running += c
        for mark in (50, 80, 95):
            if mark not in reach and total and running * 100 >= mark * total:
                reach[mark] = n
    span = (max(times) - min(times)) if times else 0.0
    return {"version": VERSION, "alerts": total, "timed": len(times), "span_seconds": span,
            "first": min(times) if times else None, "last": max(times) if times else None,
            "rules_fired": len(rules), "rules_for": reach,
            "rules": [{"id": r, "level": level_of[r], "says": said[r], "alerts": c, "repeats": repeats[r]} for r, c in ranked],
            "machines": [{"name": m, "alerts": c} for m, c in machines.most_common()],
            "pairs": [{"machine": m, "rule": r, "alerts": c} for (m, r), c in pairs.most_common()],
            "levels": [{"level": lv, "alerts": c} for lv, c in sorted(levels.items(), reverse=True)],
            "hours": [hours.get(h, 0) for h in range(24)], "repeats": sum(repeats.values()), "repeat_seconds": repeat_seconds}


def pct(part, whole):
    return f"{100.0 * part / whole:.1f}%" if whole else "0.0%"


def first_look(numbers, top=15):
    """Rules worth opening first, with the reason. Candidates, not advice to switch anything off."""
    total, out = numbers["alerts"], []
    biggest = {}
    for p in numbers["pairs"]:
        biggest.setdefault(p["rule"], p)
    for r in numbers["rules"][:top]:
        if r["alerts"] * 100 < 5 * total:
            break
        why = []
        one = biggest[r["id"]]
        if one["alerts"] * 100 >= 60 * r["alerts"] and len(numbers["machines"]) > 1:
            why.append(f"{pct(one['alerts'], r['alerts'])} of it comes from one machine, {one['machine']}: look at that machine before the rule")
        if r["repeats"] * 100 >= 50 * r["alerts"]:
            why.append(f"{pct(r['repeats'], r['alerts'])} of it is the same alert again within {numbers['repeat_seconds']} seconds: "
                       f"a frequency or ignore setting on the rule would fold those together")
        if 0 <= r["level"] <= 5:
            why.append(f"it is level {r['level']}: ask whether alerts below your queue's level should reach it at all")
        if why:
            out.append((r, why))
    return out


def clip(text, width=58):
    return text if len(text) <= width else text[:width - 1].rstrip() + "…"


def report(numbers, name="the file", skipped=0, top=15):
    n, total = numbers, numbers["alerts"]
    if not total:
        return f"No Wazuh alerts were found in {name}."
    out = ["# Where the alert noise comes from", "", f"File: {name}. Alerts read: {total:,}."
           + (f" Lines that could not be read: {skipped:,}." if skipped else "")]
    if n["first"] is not None:
        day = lambda s: datetime.datetime.fromtimestamp(s, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
        hours = n["span_seconds"] / 3600
        rate = f" That is {total / hours:,.0f} an hour." if hours >= 1 else ""
        out.append(f"Period: {day(n['first'])} to {day(n['last'])} UTC, {hours:,.1f} hours.{rate}")
    r = n["rules_for"]
    half = r.get(50, n["rules_fired"])
    out += ["", "## How concentrated it is", "",
            f"{n['rules_fired']} rules fired. {half} of them {'makes' if half == 1 else 'make'} half of the alerts, "
            f"{r.get(80, n['rules_fired'])} make 80% and {r.get(95, n['rules_fired'])} make 95%.",
            f"The same alert repeating on one machine within {n['repeat_seconds']} seconds: {n['repeats']:,} alerts, {pct(n['repeats'], total)} of all.",
            "", "## The rules that make the most alerts", "",
            "| Rule | Level | What it says | Alerts | Share | Running total |", "| --- | --- | --- | --- | --- | --- |"]
    running = 0
    for x in n["rules"][:top]:
        running += x["alerts"]
        out.append(f"| {x['id']} | {x['level']} | {clip(x['says'])} | {x['alerts']:,} | {pct(x['alerts'], total)} | {pct(running, total)} |")
    looks = first_look(n, top)
    out += ["", "## What to look at first", ""]
    if looks:
        for x, why in looks:
            out.append(f"- Rule {x['id']} ({clip(x['says'], 48)}), {pct(x['alerts'], total)} of all alerts: " + "; ".join(why) + ".")
    else:
        out.append("No rule stands out by these checks: none of the big ones is one machine's doing, mostly repeats, or low level.")
    out += ["", "These are places to look, not rules to switch off. A noisy rule can still carry the one alert that matters.",
            "", "## One machine, one rule", "", "| Machine | Rule | Alerts | Share of all | Share of that rule |", "| --- | --- | --- | --- | --- |"]
    of_rule = {x["id"]: x["alerts"] for x in n["rules"]}
    for p in n["pairs"][:top]:
        out.append(f"| {p['machine']} | {p['rule']} | {p['alerts']:,} | {pct(p['alerts'], total)} | {pct(p['alerts'], of_rule[p['rule']])} |")
    out += ["", "## Machines", "", "| Machine | Alerts | Share |", "| --- | --- | --- |"]
    out += [f"| {m['name']} | {m['alerts']:,} | {pct(m['alerts'], total)} |" for m in n["machines"][:top]]
    out += ["", "## Levels", "", "| Level | Alerts | Share |", "| --- | --- | --- |"]
    out += [f"| {x['level'] if x['level'] >= 0 else 'none'} | {x['alerts']:,} | {pct(x['alerts'], total)} |" for x in n["levels"]]
    if n["timed"]:
        busy = sorted(range(24), key=lambda h: -n["hours"][h])[:3]
        out += ["", "## Hours", "", "Busiest hours of the day, UTC: " + ", ".join(f"{h:02d}:00 ({n['hours'][h]:,})" for h in busy) + "."]
    out += ["", "This report counts. It does not say which alerts are safe to close: that takes reading each one."]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Where the alert noise in a Wazuh alert file comes from.")
    ap.add_argument("alerts", help="alerts.json, or a rotated .json.gz")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--hide-names", action="store_true", help="show machines as machine-1, machine-2, ...")
    ap.add_argument("--repeat-seconds", type=int, default=60)
    ap.add_argument("--out", help="also write the report to this file")
    ap.add_argument("--json", help="also write the numbers as JSON")
    args = ap.parse_args(argv)
    try:
        alerts, skipped = read(args.alerts)
    except OSError as e:
        raise SystemExit(f"Could not read {args.alerts}: {e.strerror or e}")
    numbers = count(alerts, args.repeat_seconds, args.hide_names)
    text = report(numbers, args.alerts.replace("\\", "/").rsplit("/", 1)[-1], skipped, args.top)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(numbers, f, indent=1)
    return 0 if alerts else 1


if __name__ == "__main__":
    sys.exit(main())

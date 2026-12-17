# wazuh-noise

Where the alert noise in a Wazuh alert file comes from.

It is one Python file with no dependencies. You run it on your own Wazuh server, on a copy of a day's
alerts. It reads the file where it is and sends nothing anywhere.

## What it tells you

- How few rules make most of the alerts.
- Which machine makes a rule noisy.
- How much of the volume is the same alert repeating on one machine.
- Which rules to look at first, and why.

## Use it

With Python 3.8 or later:

```
sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts-day.json
python3 wazuh_noise.py ~/alerts-day.json
```

It also reads a rotated file such as `ossec-alerts-08.json.gz`.

## What the report looks like

From the made-up day in [`examples/`](examples/), with the full report in
[`examples/report-sample.md`](examples/report-sample.md):

```
10 rules fired. 2 of them make half of the alerts, 4 make 80% and 6 make 95%.
The same alert repeating on one machine within 60 seconds: 382 alerts, 38.5% of all.

| Rule | Level | What it says | Alerts | Share | Running total |
| 60106 | 3 | Windows Logon Success | 420 | 42.3% | 42.3% |
| 5710 | 5 | sshd: Attempt to login using a non-existent user | 260 | 26.2% | 68.5% |

- Rule 60106 (Windows Logon Success), 42.3% of all alerts: 78.6% of it comes from one machine,
  HQ-DC-01: look at that machine before the rule; 78.6% of it is the same alert again within
  60 seconds: a frequency or ignore setting on the rule would fold those together; ...
```

## Options

| Option | What it does |
| --- | --- |
| `--top N` | How many rules, machines and pairs to list. The default is 15. |
| `--hide-names` | Show machines as `machine-1`, `machine-2`, so the report can be shared. |
| `--repeat-seconds N` | How close two alerts of one rule on one machine must be to count as a repeat. The default is 60. |
| `--out FILE` | Also write the report to this file. |
| `--json FILE` | Also write the numbers as JSON. |

## What it does not do

It does not say which alerts are safe to close. A noisy rule can still carry the one alert that matters.
This counts; a person, or a tool that reads each alert, decides. The rules it lists are places to look,
not rules to switch off.

## Tests

```
pip install pytest
pytest
```

The tests use made-up alerts only.

## Where it comes from

It was written for [Triagle](https://triagle.tech), which reads each Wazuh alert, closes the routine ones
by tested rule with a written reason, and brings the rest to a person. To share a day of alerts for that
kind of reading, [wazuh-scrub](https://github.com/triagle/wazuh-scrub) takes the names out first.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

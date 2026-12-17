# Where the alert noise comes from

File: alerts-sample.json. Alerts read: 993.
Period: 2026-12-07 00:00 to 2026-12-07 23:58 UTC, 24.0 hours. That is 41 an hour.

## How concentrated it is

10 rules fired. 2 of them make half of the alerts, 4 make 80% and 6 make 95%.
The same alert repeating on one machine within 60 seconds: 382 alerts, 38.5% of all.

## The rules that make the most alerts

| Rule | Level | What it says | Alerts | Share | Running total |
| --- | --- | --- | --- | --- | --- |
| 60106 | 3 | Windows Logon Success | 420 | 42.3% | 42.3% |
| 5710 | 5 | sshd: Attempt to login using a non-existent user | 260 | 26.2% | 68.5% |
| 550 | 7 | Integrity checksum changed. | 90 | 9.1% | 77.5% |
| 5402 | 3 | Successful sudo to ROOT executed. | 70 | 7.0% | 84.6% |
| 61138 | 5 | New Windows Service Created | 60 | 6.0% | 90.6% |
| 31101 | 5 | Web server 400 error code. | 55 | 5.5% | 96.2% |
| 2902 | 7 | New dpkg (Debian Package) installed. | 20 | 2.0% | 98.2% |
| 5716 | 5 | sshd: authentication failed. | 15 | 1.5% | 99.7% |
| 92057 | 12 | Powershell process spawned with an encoded command | 2 | 0.2% | 99.9% |
| 100002 | 13 | LSASS process access | 1 | 0.1% | 100.0% |

## What to look at first

- Rule 60106 (Windows Logon Success), 42.3% of all alerts: 78.6% of it comes from one machine, HQ-DC-01: look at that machine before the rule; 78.6% of it is the same alert again within 60 seconds: a frequency or ignore setting on the rule would fold those together; it is level 3: ask whether alerts below your queue's level should reach it at all.
- Rule 5710 (sshd: Attempt to login using a non-existent user), 26.2% of all alerts: 100.0% of it comes from one machine, web-1: look at that machine before the rule; it is level 5: ask whether alerts below your queue's level should reach it at all.
- Rule 5402 (Successful sudo to ROOT executed.), 7.0% of all alerts: it is level 3: ask whether alerts below your queue's level should reach it at all.
- Rule 61138 (New Windows Service Created), 6.0% of all alerts: it is level 5: ask whether alerts below your queue's level should reach it at all.
- Rule 31101 (Web server 400 error code.), 5.5% of all alerts: it is level 5: ask whether alerts below your queue's level should reach it at all.

These are places to look, not rules to switch off. A noisy rule can still carry the one alert that matters.

## One machine, one rule

| Machine | Rule | Alerts | Share of all | Share of that rule |
| --- | --- | --- | --- | --- |
| HQ-DC-01 | 60106 | 330 | 33.2% | 78.6% |
| web-1 | 5710 | 260 | 26.2% | 100.0% |
| FIN-LAPTOP-07 | 60106 | 46 | 4.6% | 11.0% |
| FIN-LAPTOP-11 | 60106 | 44 | 4.4% | 10.5% |
| db-1 | 550 | 19 | 1.9% | 21.1% |
| FIN-LAPTOP-11 | 550 | 14 | 1.4% | 15.6% |
| web-1 | 550 | 14 | 1.4% | 15.6% |
| web-1 | 5402 | 14 | 1.4% | 20.0% |
| HQ-DC-01 | 61138 | 13 | 1.3% | 21.7% |
| web-2 | 550 | 12 | 1.2% | 13.3% |
| web-1 | 31101 | 12 | 1.2% | 21.8% |
| FIN-LAPTOP-07 | 550 | 12 | 1.2% | 13.3% |
| FIN-LAPTOP-07 | 61138 | 11 | 1.1% | 18.3% |
| FIN-LAPTOP-11 | 31101 | 10 | 1.0% | 18.2% |
| db-1 | 5402 | 10 | 1.0% | 14.3% |

## Machines

| Machine | Alerts | Share |
| --- | --- | --- |
| HQ-DC-01 | 375 | 37.8% |
| web-1 | 312 | 31.4% |
| FIN-LAPTOP-07 | 93 | 9.4% |
| FIN-LAPTOP-11 | 89 | 9.0% |
| db-1 | 49 | 4.9% |
| mail-1 | 41 | 4.1% |
| web-2 | 34 | 3.4% |

## Levels

| Level | Alerts | Share |
| --- | --- | --- |
| 13 | 1 | 0.1% |
| 12 | 2 | 0.2% |
| 7 | 110 | 11.1% |
| 5 | 390 | 39.3% |
| 3 | 490 | 49.3% |

## Hours

Busiest hours of the day, UTC: 00:00 (357), 05:00 (35), 07:00 (35).

This report counts. It does not say which alerts are safe to close: that takes reading each one.

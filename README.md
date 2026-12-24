# Alert Triage

A Python script that reads login records, groups failed logins by IP address, and labels each one High, Medium, or Low. It recommends a next step for a person to approve and never changes anything itself.

All log data here is made up.

## Run it

```
python3 triage.py sample_auth.log known_ips.csv expected.csv
```

It needs Python 3 and nothing else. Leave off `expected.csv` to skip the accuracy check.

## Rules

The script counts failures over two windows: the last 10 minutes and the last 24 hours. Both counts restart after a successful login.

| Level | Rule | Why |
| --- | --- | --- |
| High | 10+ failures in 10 minutes, then a login | Likely a brute force attack that worked |
| High | 10+ failures in 24 hours, then a login from an IP that person doesn't normally use | Likely a slow attack, spread out to avoid notice |
| Medium | 5–9 failures in 10 minutes, then a login | Could be focused guessing with stolen or partial credentials |
| Medium | 10+ failures in 10 minutes, no login | An attack that hasn't worked yet |
| Medium | 2–4 failures in 10 minutes, then a login from an IP that person doesn't normally use | Could be a targeted attack with stolen credentials |
| Low | 2–4 failures in 10 minutes, then a login | Usually a typo or forgotten password |

## Test results

| Version   | Correct   | What it got wrong                                                         |
| ---       | ---       | ---                                                                       |
| 1         | 9 of 11   | Missed a slow brute force attack; overrated typos from a shared office IP |
| 2         | 10 of 11  | Still overrates typos from a shared office IP                             |

## How it was built

I wrote the first severity rules and came up with using a long and a short window. An AI assistant (Claude) helped write the framework for version 1 of the code and generate the sample log data to test it on.

## What I changed and why

- **Added a 24-hour window.** An attacker can wait out a 10-minute window by spacing out attempts. Version 1 missed 12 failures spaced 15 minutes apart, followed by a login.
- **Made the 24-hour rule require an unfamiliar IP.** Without that, someone who mistypes their password several times over a day from their usual IP would be wrongly marked High.
- **Restarted both counts after a successful login.** Otherwise, normal typos before each login add up over the day and look like an attack.
- **Fixed a bug I caused.** While adding the new rule, I deleted the lines that save each finding, so every IP came back as None. The accuracy check caught it by dropping to 2 of 11.

## Known limits

- Several people making typos from a shared office IP can look like one attacker.
- Failures are grouped by IP, so an attack spread across many IPs would be missed.
- When an attack hasn't worked, the next step still says to contact the account owner, even if the account doesn't exist.
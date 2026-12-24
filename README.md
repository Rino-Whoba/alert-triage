# Alert Triage

A Python script that reads login records, groups failed logins by IP address, and labels each one High, Medium, or Low. It recommends a next step for a person to approve and never changes anything itself.

All log data here is made up.

## Run it

```
python3 triage.py sample_auth.log known_ips.csv expected.csv
```

It needs Python 3 and nothing else. Leave off `expected.csv` to skip the accuracy check.

## Rules

Failures must happen within 10 minutes of each other.

| Level | Rule | Why |
| --- | --- | --- |
| High | 10+ failures, then a login | Likely a brute force attack that worked |
| Medium | 5–9 failures, then a login | Could be focused guessing with stolen or partial credentials |
| Medium | 10+ failures, no login | An attack that hasn't worked yet |
| Medium | 2–4 failures, then a login from an IP that person doesn't normally use | Could be a targeted attack with stolen credentials |
| Low | 2–4 failures, then a login | Usually a typo or forgotten password |

## Test results

| Version | Correct | What it got wrong |
| --- | --- | --- |
| 1 | 9 of 11 | Missed a slow brute force attack; overrated typos from a shared office IP |

## How it was built

I wrote the first severity rules. An AI assistant (Claude) helped write version 1 of the code and the sample data.

## What I changed and why

- 

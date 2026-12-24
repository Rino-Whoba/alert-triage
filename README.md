# Alert Triage

A Python script that reads login records, groups failed logins by IP address, and labels each one High, Medium, or Low. It recommends a next step for a person to approve and never changes anything itself.

All log data here is made up.

## Run it

```
python3 triage.py sample_auth.log known_ips.csv expected.csv
python3 triage.py test2_auth.log test2_known_ips.csv test2_expected.csv
```

It needs Python 3 and nothing else. Leave off the last file to skip the accuracy check.

## Rules

The script counts failures over two windows: the last 10 minutes and the last 24 hours. Failures are tracked per person, and a successful login clears only that person's failures.

| Level | Rule | Why |
| --- | --- | --- |
| High | 10+ failures in 10 minutes, then a login | Likely a brute force attack that worked |
| High | 10+ failures in 24 hours, then a login from an IP that person doesn't normally use | Likely a slow attack, spread out to avoid notice |
| Medium | 5–9 failures in 10 minutes, then a login | Could be focused guessing with stolen or partial credentials |
| Medium | 10+ failures in 10 minutes, no login | An attack that hasn't worked yet |
| Medium | 2–4 failures in 10 minutes, then a login from an IP that person doesn't normally use | Could be a targeted attack with stolen credentials |
| Low | 2–4 failures in 10 minutes, then a login | Usually a typo or forgotten password |
| Low | A Medium login alert where everyone who failed normally uses that IP and no one failed 5+ times | Usually several people making typos in a shared office |

## Test results

Set 1 has 11 cases. Set 2 has 12 harder ones, written after version 2.

| Version | Set 1    | Set 2   | What it got wrong |
| ---     | ---      | ---     | --- |
| 1       | 9 of 11  | not run | Missed a slow brute force attack; overrated typos from a shared office IP |
| 2       | 10 of 11 | 7 of 12 | Still overrated shared office typos; missed an insider's guesses, plus the three version 3 misses |
| 3       | 11 of 11 | 9 of 12 | Three cases in set 2, listed under Known limits |

## How it was built

I wrote the first severity rules and came up with using a long and a short window. An AI assistant (Claude) helped write the framework for version 1 of the code and generate the sample log data to test it on. It also helped me work out the code for versions 2 and 3.

## What I changed and why

- **Added a 24-hour window.** An attacker can wait out a 10-minute window by spacing out attempts. Version 1 missed 12 failures spaced 15 minutes apart, followed by a login.
- **Made the 24-hour rule require an unfamiliar IP.** Without that, someone who mistypes their password several times over a day from their usual IP would be wrongly marked High.
- **Restarted the count after a successful login.** Otherwise, normal typos before each login add up over the day and look like an attack.
- **Tracked failures per person, not just per IP.** Several coworkers making one typo each no longer looks like one attacker.
- **Cleared only the failures of the person who logged in.** Before, an insider could guess at a coworker's password, log in as themselves, and wipe the count.
- **Fixed a bug I caused.** While adding the new rule, I deleted the lines that save each finding, so every IP came back as None. The accuracy check caught it by dropping to 2 of 11.

## Known limits

- One guess each at many accounts is missed if there are fewer than 10 guesses and no login.
- A phone retrying an old saved password is marked Medium, even from the person's usual IP.
- A slow attack is missed if the person has no usual IP on file, such as a new hire.
- Someone inside a shared office can still make a few guesses at each coworker's account and stay at Low.
- Failures are grouped by IP, so an attack spread across many IPs would be missed.
- When an attack hasn't worked, the next step still says to contact the account owner, even if the account doesn't exist.
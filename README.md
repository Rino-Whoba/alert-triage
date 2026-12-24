# Alert Triage

A Python script that reads login records, groups failed logins by IP address, and labels each one High, Medium, or Low. It recommends a next step for a person to approve and never changes anything itself.

All log data here is made up.

## Run it

```
python3 triage.py sample_auth.log known_ips.csv expected.csv
python3 triage.py test2_auth.log test2_known_ips.csv test2_expected.csv
python3 triage.py test2_auth_milo_breach.log test2_known_ips.csv test2_expected_milo_breach.csv
```

It needs Python 3 and nothing else. Leave off the last file to skip the accuracy check.

## Rules

The script counts failures over two windows: the last 10 minutes and the last 24 hours. Failures are tracked per person, and a successful login clears only that person's failures.

| Level | Rule | Why |
| --- | --- | --- |
| High | 10+ failures in 10 minutes, then a login | Likely a brute force attack that worked |
| High | 10+ failures in 24 hours, then a login from an IP that person doesn't normally use | Likely a slow attack, spread out to avoid notice |
| High | 5+ other accounts tried in 24 hours, then a login, from an IP none of them normally use | Likely password spraying that worked |
| Medium | 5+ different accounts tried in 24 hours, no login, from an IP none of them normally use | Likely password spraying that hasn't worked yet |
| Medium | 5–9 failures in 10 minutes, then a login | Could be focused guessing with stolen or partial credentials |
| Medium | 10+ failures in 10 minutes, no login | An attack that hasn't worked yet |
| Medium | 2–4 failures in 10 minutes, then a login from an IP that person doesn't normally use | Could be a targeted attack with stolen credentials |
| Low | 2–4 failures in 10 minutes, then a login | Usually a typo or forgotten password |
| Low | A Medium login alert where everyone who failed normally uses that IP and no one failed 5+ times | Usually several people making typos in a shared office |

## Test results

Set 1 has 11 cases and set 2 has 12 harder ones. Set 3 is a copy of set 2 with one case I changed, where a password spray gets into Milo's account.

| Version | Set 1    | Set 2    | Set 3    | Main change                 |
| ---     | ---      | ---      | ---      | ---                         |
| 1       | 9 of 11  | 5 of 12  | 5 of 12  | First rules                 |
| 2       | 10 of 11 | 6 of 12  | 6 of 12  | 24-hour window              |
| 3       | 11 of 11 | 8 of 12  | 8 of 12  | Failures tracked per person |
| 4       | 11 of 11 | 10 of 12 | 10 of 12 | Password spraying rules     |

Across the 24 different cases, version 4 gets 22 right. The two it misses are the first two items under Known limits.

These scores use the corrected label for one set 2 case (see below). The tests are small and made up, so they show how the rules behave, not how accurate the script would be on real logs.

## How it was built

I wrote the severity rules and came up with using a long and a short window. An AI assistant (Claude) helped write version 1 of the code from my rules, along with most of the test data, and helped with the code for later versions. I tested each version, chose what to fix, and wrote the test where a password spray succeeds.

## What I changed and why

- **Added a 24-hour window.** An attacker can wait out a 10-minute window by spacing out attempts. Version 1 missed 12 failures spaced 15 minutes apart, followed by a login.
- **Made the 24-hour rule require an unfamiliar IP.** Without that, someone who mistypes their password several times over a day from their usual IP would be wrongly marked High.
- **Restarted the count after a successful login.** Otherwise, normal typos before each login add up over the day and look like an attack.
- **Tracked failures per person, not just per IP.** Several coworkers making one typo each no longer looks like one attacker.
- **Cleared only the failures of the person who logged in.** Before, an insider could guess at a coworker's password, log in as themselves, and wipe the count.
- **Added rules for password spraying.** The script missed an attacker making one guess each at eight accounts. It now counts how many different accounts an IP tries.
- **Raised spraying to High when it works.** I wrote a test where the spray got into Milo's account, and the script only marked it Medium.
- **Corrected a test label.** That fix showed that a set 2 case, where one of several stolen logins worked, should have been High instead of Medium.
- **Changed the next step for attacks with no login.** It now says to flag the IP and ask to approve a block, after checking that it isn't an office or employee address.
- **Fixed a bug I caused.** While adding the new rule, I deleted the lines that save each finding, so every IP came back as None. The accuracy check caught it by dropping to 2 of 11.
- **Fixed the order of same-second events.** A login in the same second as the last failure was handled first, so a fast attack could be undercounted.

## Known limits

- A phone retrying an old saved password is marked Medium, even from the person's usual IP.
- A slow attack is missed if the person has no usual IP on file, such as a new hire.
- Someone inside a shared office can still make a few guesses at each coworker's account and stay at Low.
- Failures are grouped by IP, so an attack spread across many IPs would be missed.
- The script picks the "no login" next step by looking for those words in the reason, so rewording that message would break it.

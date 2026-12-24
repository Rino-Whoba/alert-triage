#!/usr/bin/env python3
"""Sort failed-login activity into High / Medium / Low for a person to review.

Usage:
    python3 triage.py LOG_FILE KNOWN_IPS_FILE [EXPECTED_FILE]

Files:
    LOG_FILE        SSH login records in syslog format, for example:
                    Dec 20 02:10:04 web01 sshd[2003]: Failed password for alice
                    from 203.0.113.5 port 50122 ssh2   (all on one line)
    KNOWN_IPS_FILE  CSV with the columns user,ip. One row for each address a
                    person normally uses.
    EXPECTED_FILE   Optional CSV with the columns ip,level,why. If given, the
                    script also reports how many results match it.

How it works:
    1. Read the log and group logins by IP address.
    2. Go through each IP's logins in time order, counting recent failures.
    3. Keep the most serious finding for each IP.
    4. Print the findings, most serious first, with a suggested next step.

It only recommends next steps. It never blocks an IP or changes an account.
See README.md for the full list of rules and known limits.
"""

import csv
import re
import sys
from collections import defaultdict, Counter
from datetime import datetime, timedelta

# --- Rules you can change ---
WINDOW = timedelta(minutes=10)     # short window: catches fast guessing
LONG_WINDOW = timedelta(hours=24)  # long window: catches slow attacks and spraying
HIGH, MEDIUM, LOW = 10, 5, 2       # failures needed for each level
                                   # MEDIUM is also the number of accounts that counts as spraying
YEAR = 2026                        # syslog leaves out the year, so set it here

# Least to most serious. The order matters: a level's position is used to compare findings.
LEVELS = ["None", "Low", "Medium", "High"]
NEXT_STEP = {
    "High": "Contact the account owner now. Ask to approve a password reset and session sign-out.",
    "Medium": "Check with the account owner today and review what the IP did.",
    "Low": "Note it. No action unless it happens again.",
}

# Used instead of NEXT_STEP when nobody got in. main() chooses it by looking for the
# words "no login" in the reason, so keep those words if you edit the messages.
NO_LOGIN_STEP = "Flag this IP. If it isn't an office or employee address, ask to approve a block."

# Captures: time, repeat count (if any), Failed or Accepted, username, IP.
# syslog may shorten identical lines to "message repeated 5 times: [ ... ]", so the
# second part reads that count.
LINE = re.compile(
    r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) .*?"
    r"(?:message repeated (\d+) times: \[ )?"
    r"(Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+)"
)


def read_events(path):
    """Read the log and group its login events by IP address.

    Lines that aren't password logins are skipped. A line that says "message
    repeated 5 times" is added as five separate events.

    Returns {ip: [(time, 'Failed' or 'Accepted', user), ...]}.
    """
    events = defaultdict(list)
    with open(path) as f:
        for line in f:
            m = LINE.search(line)
            if not m:
                continue
            stamp, repeats, result, user, ip = m.groups()
            when = datetime.strptime(f"{YEAR} {stamp}", "%Y %b %d %H:%M:%S")
            events[ip] += [(when, result, user)] * int(repeats or 1)
    return events


def read_known_ips(path):
    """Read the addresses each person normally uses.

    Returns {user: {ip, ...}}. Someone who isn't in the file gets an empty set,
    which means "we don't know their usual address", not "every address is new".
    """
    known = defaultdict(set)
    with open(path) as f:
        for row in csv.DictReader(f):
            known[row["user"]].add(row["ip"])
    return known


def score(failures, user, ip, known):
    """Score a successful login by the failures in the short window before it.

    A few failures are usually a typo, so they're Low. If the login came from an
    address the person doesn't normally use, they're Medium instead.

    Returns (level, reason).
    """
    if failures >= HIGH:
        return "High", f"{failures} failures, then {user} logged in"
    if failures >= MEDIUM:
        return "Medium", f"{failures} failures, then {user} logged in"
    if failures >= LOW:
        if known[user] and ip not in known[user]:
            return "Medium", f"{failures} failures, then {user} logged in from a new IP"
        return "Low", f"{failures} failures, then {user} logged in"
    return "None", "Nothing unusual"


def triage(events, known):
    """Apply every rule to each IP and keep its most serious finding.

    events: the result of read_events()
    known:  the result of read_known_ips()

    Returns {ip: (level, reason)}.
    """
    results = {}
    for ip, items in events.items():
        best = ("None", "Nothing unusual")
        # Failures still inside each window, stored as (time, user)
        recent = []
        long_recent = []
        for when, result, user in sorted(items, key=lambda e: e[0]):
            # Drop failures that are now too old to count
            recent = [(t, u) for t, u in recent if when - t <= WINDOW]
            long_recent = [(t, u) for t, u in long_recent if when - t <= LONG_WINDOW]
            if result == "Failed":
                recent.append((when, user))
                long_recent.append((when, user))
                # Many failures and no login: an attack that hasn't worked yet
                found = ("Medium", f"{len(recent)} failures, no login") if len(recent) >= HIGH else best

                # Password spraying: a few guesses at many accounts. Count accounts, not
                # attempts, so one person forgetting their own password isn't flagged.
                people = {u for t, u in long_recent}
                unfamiliar = not any(ip in known[u] for u in people)
                if len(people) >= MEDIUM and unfamiliar:
                    found = ("Medium", f"{len(people)} different accounts tried, no login")
            else:
                found = score(len(recent), user, ip, known)

                # Slow attack: too spread out for the short window to notice. The new-IP
                # check keeps someone with typos at their usual address from being flagged.
                new_ip = known[user] and ip not in known[user]
                if len(long_recent) >= HIGH and new_ip:
                    found = ("High", f"{len(long_recent)} failures in 24 hours, then {user} logged in from a new IP")

                # Password spraying that worked: many other accounts tried, then one opened
                people = {u for t, u in long_recent} - {user}
                unfamiliar = not any(ip in known[u] for u in people | {user})
                if len(people) >= MEDIUM and unfamiliar:
                    found = ("High", f"{len(people)} other accounts tried, then {user} logged in")

                # Shared office: several people with a typo or two each, all at their usual
                # address. Lower it to Low instead of hiding it, in case it's an insider.
                tabs = Counter(u for t, u in recent)
                all_usual = all(ip in known[u] for u in tabs)
                if found[0] == "Medium" and all_usual and max(tabs.values()) < MEDIUM:
                    found = ("Low", f"{len(recent)} failures by {len(tabs)} people at their usual IP")

                # Clear only this person's failures. Clearing everyone's would let an insider
                # log in as themselves to erase their guesses at a coworker's account.
                recent = [(t, u) for t, u in recent if u != user]
                long_recent = [(t, u) for t, u in long_recent if u != user]

            # Save the finding if it's at least as serious as the worst one so far
            if LEVELS.index(found[0]) >= LEVELS.index(best[0]) and found[0] != "None":
                best = found
        results[ip] = best
    return results


def main():
    """Run the triage, print the findings, and check them if an answer file is given."""
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    results = triage(read_events(sys.argv[1]), read_known_ips(sys.argv[2]))

    # Most serious first. IPs with nothing unusual are left out.
    for ip, (level, reason) in sorted(results.items(), key=lambda r: -LEVELS.index(r[1][0])):
        if level != "None":
            step = NO_LOGIN_STEP if "no login" in reason else NEXT_STEP[level]
            print(f"[{level.upper()}] {ip}: {reason}\n    Next step: {step}")

    # Optional accuracy check against the expected answers
    if len(sys.argv) > 3:
        with open(sys.argv[3]) as f:
            expected = {row["ip"]: row for row in csv.DictReader(f)}
        wrong = [ip for ip in expected if results.get(ip, ("None",))[0] != expected[ip]["level"]]
        print(f"\nCorrect: {len(expected) - len(wrong)} of {len(expected)}")
        for ip in wrong:
            print(f"  WRONG {ip}: got {results.get(ip, ('None',))[0]}, "
                  f"expected {expected[ip]['level']} ({expected[ip]['why']})")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Sort failed-login activity into High / Medium / Low for a person to review.

Usage: python3 triage.py sample_auth.log known_ips.csv [expected.csv]

It only recommends next steps. It never blocks an IP or changes an account.
"""

import csv
import re
import sys
from collections import defaultdict, Counter
from datetime import datetime, timedelta

# --- Rules you can change ---
WINDOW = timedelta(minutes=10)  # failures must fall within this long of each other
LONG_WINDOW = timedelta(hours=24) # failures over a long session of attempts
HIGH, MEDIUM, LOW = 10, 5, 2    # failures needed before a successful login
YEAR = 2026                     # these logs leave out the year

LEVELS = ["None", "Low", "Medium", "High"]
NEXT_STEP = {
    "High": "Contact the account owner now. Ask to approve a password reset and session sign-out.",
    "Medium": "Check with the account owner today and review what the IP did.",
    "Low": "Note it. No action unless it happens again.",
}

LINE = re.compile(
    r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) .*?"
    r"(?:message repeated (\d+) times: \[ )?"
    r"(Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+)"
)


def read_events(path):
    """Return {ip: [(time, 'Failed' or 'Accepted', user), ...]}."""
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
    """Return {user: {ip, ...}} for the addresses each person normally uses."""
    known = defaultdict(set)
    with open(path) as f:
        for row in csv.DictReader(f):
            known[row["user"]].add(row["ip"])
    return known


def score(failures, user, ip, known):
    """Score one successful login by the failures just before it."""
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
    """Return {ip: (level, reason)}, keeping the most serious finding per IP."""
    results = {}
    for ip, items in events.items():
        best = ("None", "Nothing unusual")
        recent = []  # times of failures still inside the window
        long_recent = []
        for when, result, user in sorted(items):
            recent = [(t, u) for t, u in recent if when - t <= WINDOW]
            long_recent = [(t, u) for t, u in long_recent if when - t <= LONG_WINDOW]
            if result == "Failed":
                recent.append((when, user))
                long_recent.append((when, user))
                # Many failures and no login: an attack that hasn't worked yet
                found = ("Medium", f"{len(recent)} failures, no login") if len(recent) >= HIGH else best
            else:
                found = score(len(recent), user, ip, known)
                new_ip = known[user] and ip not in known[user]
                if len(long_recent) >= HIGH and new_ip:
                    found = ("High", f"{len(long_recent)} failures in 24 hours, then {user} logged in from a new IP")
                tabs = Counter(u for t, u in recent)
                all_usual = all(ip in known[u] for u in tabs)
                if found[0] == "Medium" and all_usual and max(tabs.values()) < MEDIUM:
                    found = ("Low", f"{len(recent)} failures by {len(tabs)} people at their usual IP")
                recent = [(t, u) for t, u in recent if u != user]
                long_recent = [(t, u) for t, u in long_recent if u != user]
            if LEVELS.index(found[0]) >= LEVELS.index(best[0]) and found[0] != "None":
                best = found
        results[ip] = best
    return results


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    results = triage(read_events(sys.argv[1]), read_known_ips(sys.argv[2]))

    for ip, (level, reason) in sorted(results.items(), key=lambda r: -LEVELS.index(r[1][0])):
        if level != "None":
            print(f"[{level.upper()}] {ip}: {reason}\n    Next step: {NEXT_STEP[level]}")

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

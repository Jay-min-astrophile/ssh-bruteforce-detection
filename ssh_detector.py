#!/usr/bin/env python3
"""Detect SSH brute-force attempts from an auth.log file."""
import argparse
import re
from collections import defaultdict, deque
from datetime import datetime

# Matches both classic syslog and ISO-8601 timestamps (Ubuntu 24.04+)
TS = r"(?P<ts>\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT[\d:]{8})"
FAILED = re.compile(
    TS + r".*sshd(?:-session)?\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)


def parse_ts(raw, year):
    if "T" in raw:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
    dt = datetime.strptime(f"{year} {' '.join(raw.split())}",
                           "%Y %b %d %H:%M:%S")
    return dt


def load(path, year):
    events = defaultdict(list)  # ip -> [(time, user)]
    with open(path, errors="replace") as f:
        for line in f:
            m = FAILED.search(line)
            if m:
                t = parse_ts(m["ts"], year)
                events[m["ip"]].append((t, m["user"]))
    return events


def burst(times, threshold, window_s):
    """Largest number of failures inside any sliding window."""
    q, best = deque(), 0
    for t in sorted(times):
        q.append(t)
        while (t - q[0]).total_seconds() > window_s:
            q.popleft()
        best = max(best, len(q))
    return best


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile", nargs="?", default="/var/log/auth.log")
    p.add_argument("-t", "--threshold", type=int, default=5)
    p.add_argument("-w", "--window", type=int, default=10,
                   help="window in minutes")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for syslog-style timestamps")
    a = p.parse_args()

    events = load(a.logfile, a.year)
    rows = []
    for ip, ev in events.items():
        times = [t for t, _ in ev]
        peak = burst(times, a.threshold, a.window * 60)
        if peak >= a.threshold:
            rows.append((ip, len(ev), peak,
                         sorted({u for _, u in ev}),
                         min(times), max(times)))
    rows.sort(key=lambda r: r[1], reverse=True)

    print(f"Threshold: {a.threshold} failures in {a.window} min\n")
    if not rows:
        print("No suspicious IPs found.")
        return
    for ip, total, peak, users, first, last in rows:
        print(f"[!] {ip}")
        print(f"    total failures : {total}")
        print(f"    peak in window : {peak}")
        print(f"    usernames      : {', '.join(users)}")
        print(f"    first seen     : {first}")
        print(f"    last seen      : {last}\n")


if __name__ == "__main__":
    main()

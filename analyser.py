"""Find likely SSH password attacks in an OpenSSH log.

Usage: python analyser.py data/OpenSSH_2k.log --csv findings.csv
"""
import argparse
import csv
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

LINE = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: (.*)$")
# Syslog can squash identical lines into "message repeated N times: [ ... ]".
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
# The username is chosen by the attacker and may itself contain " from <ip>".
# The greedy (.*) and the $ make us read the real address at the end of the line.
LOGIN = re.compile(
    r"^(Failed|Accepted) password for (invalid user )?(.*) from (\S+) port \d+ ssh2$"
)


@dataclass
class Event:
    time: datetime
    success: bool
    user: str
    ip: str
    count: int = 1


@dataclass
class Source:
    """Everything seen from one IP address."""
    ip: str
    failures: list = field(default_factory=list)
    successes: list = field(default_factory=list)

    @property
    def total(self):
        return sum(e.count for e in self.failures)

    @property
    def users(self):
        return {e.user for e in self.failures}

    def peak(self, window):
        """Most failures inside any period of length `window`."""
        best = running = start = 0
        for event in self.failures:
            running += event.count
            while event.time - self.failures[start].time > window:
                running -= self.failures[start].count
                start += 1
            best = max(best, running)
        return best


def parse_line(line, year):
    """Return an Event for a password login attempt, or None."""
    match = LINE.match(line.rstrip("\r\n"))
    if not match:
        return None
    stamp, message = match.groups()
    count = 1
    repeated = REPEATED.match(message)
    if repeated:
        count, message = int(repeated[1]), repeated[2]
    login = LOGIN.match(message)
    if not login:
        return None
    result, _, user, ip = login.groups()
    # Syslog has no year, so the caller supplies one.
    time = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
    return Event(time, result == "Accepted", user, ip, count)


def group_by_ip(events):
    sources = {}
    for event in sorted(events, key=lambda e: e.time):
        source = sources.setdefault(event.ip, Source(event.ip))
        (source.successes if event.success else source.failures).append(event)
    return sources


def assess(source, threshold, window, many_users=5):
    """Return (priority, reason) or None if there is nothing to review."""
    flagged = source.peak(window) >= threshold
    first_failure = source.failures[0].time if source.failures else None
    success_after = first_failure is not None and any(
        s.time >= first_failure for s in source.successes
    )
    if flagged and success_after:
        return "HIGH", "Login succeeded from an attacking address"
    if flagged:
        many = len(source.users) >= many_users
        return "MEDIUM", "Many usernames tried" if many else "Repeated password guessing"
    if success_after:
        return "REVIEW", "Login succeeded after a failure"
    if source.total >= threshold:
        return "LOW", "Slow guessing, below the rate threshold"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log")
    parser.add_argument("--threshold", type=int, default=5, help="failures needed to flag (default 5)")
    parser.add_argument("--window", type=int, default=10, help="window in minutes (default 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year of the log")
    parser.add_argument("--csv", help="also save the findings to this file")
    args = parser.parse_args()
    if args.threshold < 1 or args.window < 1:
        parser.error("--threshold and --window must be at least 1")

    with open(args.log, encoding="utf-8", errors="replace") as handle:
        events = [e for e in (parse_line(line, args.year) for line in handle) if e]
    sources = group_by_ip(events)
    window = timedelta(minutes=args.window)

    order = ["HIGH", "REVIEW", "MEDIUM", "LOW"]
    rows = []
    for source in sources.values():
        result = assess(source, args.threshold, window)
        if result:
            seen = [e.time for e in source.failures + source.successes]
            rows.append([result[0], source.ip, source.total, len(source.users), source.peak(window),
                         f"{min(seen):%d %b %H:%M:%S}", f"{max(seen):%d %b %H:%M:%S}", result[1]])
    rows.sort(key=lambda r: (order.index(r[0]), -r[2]))

    failed = sum(e.count for e in events if not e.success)
    accepted = sum(e.count for e in events if e.success)
    print(f"{failed} failed and {accepted} successful password logins from {len(sources)} addresses")
    print(f"{len(rows)} addresses to review (threshold: {args.threshold} failures in {args.window} minutes)\n")
    header = ["priority", "ip", "failures", "usernames", "peak", "first_seen", "last_seen", "reason"]
    layout = "{:<9}{:<17}{:>8}  {:>9}  {:>4}  {:<16}{:<16}{}"
    print(layout.format(*header))
    for row in rows:
        print(layout.format(*row))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerows([header, *rows])


if __name__ == "__main__":
    main()

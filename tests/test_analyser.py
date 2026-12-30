import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from analyser import assess, group_by_ip, parse_line

WINDOW = timedelta(minutes=10)


def line(time, text):
    return f"Dec 10 {time} server sshd[1]: {text}"


def failed(time, user="root", ip="192.0.2.1"):
    return line(time, f"Failed password for {user} from {ip} port 22 ssh2")


def accepted(time, ip="192.0.2.1"):
    return line(time, f"Accepted password for alice from {ip} port 22 ssh2")


def verdict(lines, threshold=5):
    events = [e for e in (parse_line(l, 2024) for l in lines) if e]
    return assess(group_by_ip(events)["192.0.2.1"], threshold, WINDOW)


class ParsingTests(unittest.TestCase):
    def test_reads_failed_login(self):
        event = parse_line(failed("06:00:00", "invalid user bob"), 2024)
        self.assertEqual((event.user, event.ip, event.success), ("bob", "192.0.2.1", False))

    def test_counts_repeated_messages(self):
        text = "message repeated 5 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]"
        self.assertEqual(parse_line(line("06:00:00", text), 2024).count, 5)

    def test_username_cannot_fake_the_address(self):
        event = parse_line(failed("06:00:00", "invalid user x from 10.0.0.1 port 1 ssh2"), 2024)
        self.assertEqual(event.ip, "192.0.2.1")

    def test_ignores_other_lines(self):
        self.assertIsNone(parse_line(line("06:00:00", "Connection closed by 192.0.2.1"), 2024))
        self.assertIsNone(parse_line("not a log line", 2024))


class AssessmentTests(unittest.TestCase):
    burst = [failed(f"06:00:0{i}") for i in range(5)]

    def test_burst_is_medium(self):
        self.assertEqual(verdict(self.burst)[0], "MEDIUM")

    def test_below_threshold_is_not_flagged(self):
        self.assertIsNone(verdict(self.burst[:4]))

    def test_success_after_burst_is_high(self):
        self.assertEqual(verdict(self.burst + [accepted("06:01:00")])[0], "HIGH")

    def test_success_before_burst_is_not_high(self):
        self.assertEqual(verdict([accepted("05:00:00")] + self.burst)[0], "MEDIUM")

    def test_one_typo_then_success_is_review(self):
        self.assertEqual(verdict([failed("06:00:00"), accepted("06:00:09")])[0], "REVIEW")

    def test_slow_guessing_is_low(self):
        self.assertEqual(verdict([failed(f"0{h}:00:00") for h in range(1, 7)])[0], "LOW")

    def test_many_usernames_named_in_reason(self):
        lines = [failed(f"06:00:0{i}", f"user{i}") for i in range(5)]
        self.assertEqual(verdict(lines)[1], "Many usernames tried")


if __name__ == "__main__":
    unittest.main()

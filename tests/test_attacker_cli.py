"""Tests for the attacker.py command-line interface.

Every call uses subprocess with sys.executable.  No server is started and the
radio commands are only ever invoked with --help, so nothing binds to the demo
ports.  Server-facing commands are pointed at a port that is provably closed.
"""
import os
import socket
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACKER = os.path.join(ROOT, "attacker.py")

COMMANDS = ["sniff", "forge", "replay", "flood", "fuzz", "can-inject", "hack", "gnss"]
SERVER_COMMANDS = [
    ["can-inject", "--car", "2"],
    ["hack", "--car", "3", "--mode", "fake-brake"],
    ["hack", "--car", "3", "--mode", "ghost"],
    ["gnss", "--car", "5", "--offset", "-30"],
]


def run(args, timeout=10):
    return subprocess.run(
        [sys.executable, ATTACKER] + args,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def closed_port():
    """Return a local TCP port that nothing is listening on."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def run_against_closed_port(args, timeout=10):
    """Run attacker.main() in a subprocess with SERVER pointing at a closed port."""
    port = closed_port()
    code = (
        "import sys, attacker; "
        f"attacker.SERVER = 'http://127.0.0.1:{port}'; "
        "sys.argv = ['attacker.py'] + sys.argv[1:]; "
        "attacker.main()"
    )
    return subprocess.run(
        [sys.executable, "-c", code] + args,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def combined(proc):
    return (proc.stdout or "") + (proc.stderr or "")


class AttackerHelpTests(unittest.TestCase):
    def test_top_level_help(self):
        p = run(["--help"])
        self.assertEqual(p.returncode, 0, combined(p))
        self.assertIn("usage:", combined(p).lower())
        self.assertNotIn("Traceback", combined(p))

    def test_every_subcommand_help(self):
        for cmd in COMMANDS:
            with self.subTest(command=cmd):
                p = run([cmd, "--help"])
                self.assertEqual(p.returncode, 0, combined(p))
                self.assertIn("usage:", combined(p).lower())
                self.assertNotIn("Traceback", combined(p))


class AttackerBadArgumentTests(unittest.TestCase):
    def assert_clean_error(self, p):
        text = combined(p)
        self.assertNotEqual(p.returncode, 0, text)
        self.assertIn("usage:", text.lower())
        self.assertNotIn("Traceback", text)
        self.assertTrue(text.strip(), "expected an error message")

    def test_no_command(self):
        self.assert_clean_error(run([]))

    def test_unknown_command(self):
        p = run(["not-a-command"])
        self.assert_clean_error(p)
        self.assertIn("invalid choice", combined(p))

    def test_non_integer_rate(self):
        p = run(["flood", "--rate", "fast"])
        self.assert_clean_error(p)
        self.assertIn("invalid int value", combined(p))

    def test_invalid_mode(self):
        p = run(["hack", "--mode", "takeover"])
        self.assert_clean_error(p)
        self.assertIn("invalid choice", combined(p))


class AttackerServerFailureTests(unittest.TestCase):
    def test_server_commands_fail_cleanly_when_nothing_listening(self):
        for args in SERVER_COMMANDS:
            with self.subTest(args=args):
                p = run_against_closed_port(args)
                text = combined(p)
                self.assertIn("demo server not reachable", text.lower())
                self.assertNotIn("Traceback", text)
                self.assertIn(p.returncode, (0, 1), text)


if __name__ == "__main__":
    unittest.main()

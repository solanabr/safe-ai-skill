#!/usr/bin/env python3
"""Offline supervisor checks using short-lived stand-ins, never a real shell."""

import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

script = Path(__file__).with_name("fuzz-hooks.py")
spec = importlib.util.spec_from_file_location("fuzz_hooks", script)
fuzz = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fuzz)


class Limits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.engine = self.root / "fake"

    def invoke(self, code, want="", timeout=2.0):
        self.engine.write_text(
            f"#!{sys.executable}\nimport os, sys, time, signal\n" + code + "\n",
            encoding="utf-8",
        )
        self.engine.chmod(0o700)
        fuzz.check(self.engine, "gate-bash", b"{}", want, time.monotonic() + timeout)

    def test_reject_nonzero_and_signals(self):
        for code in ["sys.exit(3)", "os.kill(os.getpid(), signal.SIGTERM)"]:
            with self.subTest(code=code), self.assertRaisesRegex(fuzz.Failure, "exit"):
                self.invoke(code)

    def test_reject_malformed_output_and_panic_fallback(self):
        for answer in [
            "bad JSON", "{}", '{"hookSpecificOutput":{"permissionDecision":"ask"}}',
            '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask",'
            '"permissionDecisionReason":"safe-ai-skill: the gate failed while inspecting this call; review this call manually."}}',
        ]:
            with self.subTest(answer=answer), self.assertRaises(fuzz.Failure):
                self.invoke(f"print({answer!r})", "ask")

    def test_expected_verdict_is_required(self):
        with self.assertRaisesRegex(fuzz.Failure, "expected"):
            self.invoke("pass", "ask")

    def test_bound_both_output_streams(self):
        for stream in [1, 2]:
            with self.subTest(stream=stream), self.assertRaisesRegex(fuzz.Failure, "output"):
                self.invoke(f"os.write({stream}, b'x' * 100000)")

    def test_skip_unknown_commands_and_oversize_inputs(self):
        for hook, data in [("version", b""), ("gate-bash", b"x" * 16385)]:
            with self.subTest(hook=hook), self.assertRaisesRegex(fuzz.Failure, "input"):
                fuzz.check(self.engine, hook, data, "", time.monotonic() + 2)

    def test_no_empty_or_partial_run(self):
        self.engine.write_text(f"#!{sys.executable}\n")
        self.engine.chmod(0o700)
        for rows in [[], [("gate-bash", b"{}", "")]]:
            with self.subTest(count=len(rows)), self.assertRaisesRegex(fuzz.Failure, "count"):
                fuzz.run(self.engine, rows)

    def test_exhausted_budget_starts_no_child(self):
        with self.assertRaisesRegex(fuzz.Failure, "timeout"):
            self.invoke("pass", timeout=-1)

    def test_descendants_stop_when_parent_exits_or_times_out(self):
        # A surviving descendant would write a second file after the check returns.
        for hang in [False, True]:
            with self.subTest(hang=hang):
                started = self.root / f"started-{hang}"
                escaped = self.root / f"escaped-{hang}"
                body = f"""
if os.fork() == 0:
    open({str(started)!r}, 'w').close()
    time.sleep(.35)
    open({str(escaped)!r}, 'w').close()
    os._exit(0)
end = time.monotonic()+.5
while not os.path.exists({str(started)!r}) and time.monotonic()<end:
    time.sleep(.002)
if {hang}:
    time.sleep(1)
"""
                if hang:
                    with self.assertRaisesRegex(fuzz.Failure, "timeout"):
                        self.invoke(body, timeout=.25)
                else:
                    self.invoke(body)
                self.assertTrue(started.exists())
                time.sleep(.4)
                self.assertFalse(escaped.exists())


if __name__ == "__main__":
    unittest.main()

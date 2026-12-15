#!/usr/bin/env python3
"""Offline unit checks for continuity helper boundaries."""
import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from unittest import mock
from urllib.error import URLError


SCRIPT = Path(__file__).with_name("continuity-journey.py")
SPEC = importlib.util.spec_from_file_location("continuity_journey", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load continuity journey helper")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ContinuityJourneyBoundaryTests(unittest.TestCase):
    def test_accepts_explicit_loopback_http_endpoint(self):
        self.assertEqual(MODULE.local_loopback_base("http://127.0.0.1:8088"), "http://127.0.0.1:8088")

    def test_rejects_non_loopback_or_ambiguous_targets(self):
        for value in (
            "https://127.0.0.1:8088",
            "http://localhost:8088",
            "http://127.0.0.1:8088/extra",
            "http://127.0.0.1:8088?next=external",
            "http://127.0.0.1:8088@attacker.invalid",
            "http://198.51.100.7:8088",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    MODULE.local_loopback_base(value)

    def test_rollback_observer_distinguishes_transport_and_fail_closed(self):
        ok = (200, {}, b"Protected demo service")
        responses = iter([ok, (503, {"X-Mirage-Outage-Policy": "fail_closed"}, b""), URLError("unavailable"), ok])
        handler = None

        def capture_handler(_signal, callback):
            nonlocal handler
            handler = callback

        def request(*_args, **_kwargs):
            result = next(responses)
            if isinstance(result, Exception):
                handler(None, None)
                raise result
            return result

        output = io.StringIO()
        with (mock.patch.object(MODULE.signal, "signal", side_effect=capture_handler),
              mock.patch.object(MODULE, "request", side_effect=request),
              mock.patch.object(MODULE.time, "sleep"),
              redirect_stdout(output)):
            MODULE.observe_rollback("http://127.0.0.1:8088")
        self.assertIn("ok=2 fail_closed=1 transport=1 unexpected=0 longest_unavailable_streak=2", output.getvalue())


if __name__ == "__main__":
    unittest.main()

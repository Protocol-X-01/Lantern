#!/usr/bin/env python3
"""Unit tests for MIRAGE Sentinel SIEM audit normalization."""

import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "audit_to_siem",
    Path(__file__).resolve().parent / "audit-to-siem.py",
)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


SAMPLE = {
    "time": "2026-12-20T01:00:00Z",
    "fingerprint": "abcdef0123456789abcdef0123456789",
    "score": 60,
    "reasons": ["sensitive_path_probe", "large_body_upload"],
    "decision": "deny",
    "mode": "enforce",
    "would_decide": "deny",
    "request_id": "req-42",
    "policy_id": "pol-1",
    "policy_schema_version": "mirage-policy-schema-v2",
    "build_id": "test-build",
}


class AuditToSiemTests(unittest.TestCase):
    def test_ecs_mapping(self):
        out = MOD.normalize_event(SAMPLE, "ecs")
        self.assertEqual(out["@timestamp"], SAMPLE["time"])
        self.assertEqual(out["event"]["action"], "mirage.deny")
        self.assertEqual(out["event"]["risk_score"], 60)
        self.assertEqual(out["mirage"]["would_decide"], "deny")
        tids = {t["id"] for t in out["threat"]["technique"]}
        self.assertEqual(tids, {"T1595.003", "T1567"})

    def test_ocsf_mapping(self):
        out = MOD.normalize_event(SAMPLE, "ocsf")
        self.assertEqual(out["class_uid"], 2004)
        self.assertEqual(out["severity"], "high")
        self.assertEqual(out["disposition"], "deny")

    def test_splunk_hec_mapping(self):
        out = MOD.normalize_event(SAMPLE, "splunk-hec")
        self.assertEqual(out["sourcetype"], "mirage:sentinel:audit")
        self.assertEqual(out["event"]["mitre_techniques"], ["T1595.003", "T1567"])


if __name__ == "__main__":
    unittest.main()

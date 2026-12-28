#!/usr/bin/env python3
"""Normalize MIRAGE Sentinel audit NDJSON events to ECS, OCSF, or Splunk HEC JSON lines."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

REASON_MITRE = {
    "sensitive_path_probe": ("T1595.003", "Active Scanning: Wordlist Scanning"),
    "encoded_path_probe": ("T1190", "Exploit Public-Facing Application"),
    "sensitive_query_probe": ("T1595", "Active Scanning"),
    "automation_or_missing_user_agent": ("T1595.002", "Active Scanning: Vulnerability Scanning"),
    "large_body_upload": ("T1567", "Exfiltration Over Web Service"),
    "request_rate_threshold": ("T1499", "Endpoint Denial of Service"),
}


def _mitre_for_reasons(reasons: list[str]) -> list[dict]:
    seen = set()
    techniques = []
    for r in reasons:
        if r in REASON_MITRE and r not in seen:
            seen.add(r)
            tid, name = REASON_MITRE[r]
            techniques.append({"id": tid, "name": name})
    return techniques


def _severity(score: int, decision: str, would_decide: str) -> tuple[int, str]:
    if decision in ("deny", "deceive") or would_decide in ("deny", "deceive") or score >= 60:
        return 75, "high"
    if score >= 25:
        return 45, "medium"
    return 15, "low"


def normalize_event(raw: dict, fmt: str = "ecs") -> dict:
    """Convert one MIRAGE Sentinel audit event into ECS, OCSF, or Splunk HEC format."""
    ts = str(raw.get("time") or datetime.now(timezone.utc).isoformat())
    score = int(raw.get("score", 0))
    reasons = [str(x) for x in (raw.get("reasons") or [])]
    decision = str(raw.get("decision") or "allow")
    would_decide = str(raw.get("would_decide") or decision)
    sev_num, sev_label = _severity(score, decision, would_decide)
    if raw.get("kind") == "case_defect" or decision == "defect":
        sev_num, sev_label = 80, "high"
    mitre = _mitre_for_reasons(reasons)

    if fmt == "ecs":
        return {
            "@timestamp": ts,
            "ecs": {"version": "8.11"},
            "event": {
                "kind": "alert" if sev_num >= 75 else "event",
                "category": ["web", "intrusion_detection"],
                "type": ["denied" if decision == "deny" else "info"],
                "action": f"mirage.{decision}",
                "outcome": "failure" if decision == "deny" else "success",
                "severity": sev_num,
                "risk_score": score,
                "id": raw.get("request_id", ""),
                "reason": ",".join(reasons),
            },
            "service": {
                "name": "mirage-sentinel",
                "version": raw.get("build_id", ""),
            },
            "rule": {
                "id": raw.get("policy_id", ""),
                "ruleset": raw.get("policy_schema_version", ""),
            },
            "client": {"nat": {"ip": ""}} if not raw.get("fingerprint") else {"user": {"id": raw.get("fingerprint")}},
            "threat": {"technique": mitre} if mitre else {},
            "mirage": {
                "mode": raw.get("mode", ""),
                "decision": decision,
                "would_decide": would_decide,
                "reasons": reasons,
                "score": score,
                "fingerprint": raw.get("fingerprint", ""),
                "kind": raw.get("kind", ""),
                "retention": raw.get("retention", ""),
                "seq": raw.get("seq", 0),
                "prev_hash": raw.get("prev_hash", ""),
                "event_hash": raw.get("event_hash", ""),
                "dropped": raw.get("dropped", 0),
                "write_failures": raw.get("write_failures", 0),
            },
        }

    if fmt == "ocsf":
        severity_id = 4 if sev_label == "high" else (3 if sev_label == "medium" else 1)
        return {
            "time": ts,
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "severity_id": severity_id,
            "severity": sev_label,
            "activity_id": 1,
            "finding_info": {
                "uid": raw.get("request_id", ""),
                "title": f"MIRAGE Sentinel {would_decide} (score={score})",
                "types": reasons,
            },
            "action": decision,
            "disposition": would_decide,
            "attacks": [{"technique": m} for m in mitre],
            "metadata": {
                "product": {"name": "MIRAGE Sentinel", "version": raw.get("build_id", "")},
                "profiles": ["security_control"],
            },
            "unmapped": {
                "policy_id": raw.get("policy_id", ""),
                "policy_schema_version": raw.get("policy_schema_version", ""),
                "mode": raw.get("mode", ""),
                "fingerprint": raw.get("fingerprint", ""),
                "kind": raw.get("kind", ""),
                "retention": raw.get("retention", ""),
                "seq": raw.get("seq", 0),
                "event_hash": raw.get("event_hash", ""),
                "dropped": raw.get("dropped", 0),
                "write_failures": raw.get("write_failures", 0),
            },
        }

    if fmt == "splunk-hec":
        return {
            "sourcetype": "mirage:sentinel:audit",
            "source": "mirage-sentinel",
            "event": {
                "time": ts,
                "request_id": raw.get("request_id", ""),
                "score": score,
                "reasons": reasons,
                "decision": decision,
                "would_decide": would_decide,
                "mode": raw.get("mode", ""),
                "severity": sev_label,
                "fingerprint": raw.get("fingerprint", ""),
                "policy_id": raw.get("policy_id", ""),
                "policy_schema_version": raw.get("policy_schema_version", ""),
                "build_id": raw.get("build_id", ""),
                "kind": raw.get("kind", ""),
                "retention": raw.get("retention", ""),
                "seq": raw.get("seq", 0),
                "prev_hash": raw.get("prev_hash", ""),
                "event_hash": raw.get("event_hash", ""),
                "dropped": raw.get("dropped", 0),
                "write_failures": raw.get("write_failures", 0),
                "mitre_techniques": [m["id"] for m in mitre],
            },
        }

    raise ValueError(f"Unsupported format: {fmt!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("ecs", "ocsf", "splunk-hec"), default="ecs")
    parser.add_argument("--input", type=str, default="-", help="Path to NDJSON file or - for stdin")
    args = parser.parse_args()

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    try:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            print(json.dumps(normalize_event(raw, args.format)))
    finally:
        if stream is not sys.stdin:
            stream.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

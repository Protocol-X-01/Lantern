#!/usr/bin/env python3
"""Exercise the synthetic submit-and-check flow through the local gateway."""
import concurrent.futures
from contextlib import nullcontext
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Carry synthetic receipts only to the explicitly selected loopback listener.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def local_loopback_base(value):
    """Accept only the wrapper's loopback HTTP endpoint.

    This helper drives high-concurrency synthetic requests, so it must not be
    repurposed into an external traffic generator when invoked directly.
    """
    parsed = urllib.parse.urlsplit(value)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("MIRAGE continuity base has an invalid port") from error
    valid = (
        parsed.scheme == "http"
        and parsed.hostname == "127.0.0.1"
        and parsed.username is None
        and parsed.password is None
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
        and port is not None
        and 1 <= port <= 65535
    )
    if not valid:
        raise ValueError("MIRAGE continuity base must be an explicit http://127.0.0.1:<port> endpoint")
    return f"http://127.0.0.1:{port}"


def request(base, path, data=None, headers=None, timeout=6):
    req = urllib.request.Request(base + path, data=data, headers=headers or {})
    try:
        with OPENER.open(req, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def submit(base, timeout=6):
    return request(
        base,
        "/api/requests",
        b'{"kind":"payment-status"}',
        {"Content-Type": "application/json", "User-Agent": "MIRAGE-continuity-smoke"},
        timeout=timeout,
    )


def receipt_from_body(body):
    receipt = json.loads(body)
    require(isinstance(receipt, dict), "invalid synthetic receipt")
    reference, token = receipt.get("reference", ""), receipt.get("receipt_token", "")
    require(isinstance(reference, str) and isinstance(token, str)
            and re.fullmatch(r"[0-9a-f]{32}", reference) and re.fullmatch(r"[0-9a-f]{64}", token),
            "invalid synthetic receipt")
    return reference, token


def check_receipt(base, reference, token):
    code, headers, body = request(base, "/api/requests/" + reference,
                                  headers={"Authorization": "Bearer " + token})
    require(code == 200 and headers.get("Cache-Control") == "no-store", f"receipt lookup HTTP {code}")
    require(receipt_state_matches(body), "receipt lookup returned unexpected synthetic status")


def receipt_state_matches(body):
    try:
        state = json.loads(body)
    except ValueError:
        return False
    return isinstance(state, dict) and state.get("status") == "received" and state.get("kind") == "payment-status"


def journey(base):
    code, _, page = request(base, "/journey")
    require(code == 200 and b"Submit synthetic request" in page, (code, page[:160]))
    code, _, receipt_body = submit(base)
    require(code == 202, f"submit HTTP {code}")
    reference, token = receipt_from_body(receipt_body)
    check_receipt(base, reference, token)
    code, _, _ = request(base, "/api/requests/" + reference)
    require(code == 404, f"status lookup without a receipt returned HTTP {code}")
    print("PASS synthetic journey: receipt authorizes status lookup and reference alone returns 404")


def pressure(base, refs_path):
    def pressured_submit(_):
        started = time.perf_counter()
        code, headers, body = submit(base)
        if code == 503:
            require(headers.get("X-Mirage-Outage-Policy") == "fail_closed", headers)
            require(b"MIRAGE Sentinel is unavailable" in body, body[:160])
            return code, "", time.perf_counter() - started
        require(code == 202, f"unexpected pressure response HTTP {code}")
        return code, receipt_from_body(body), time.perf_counter() - started

    started = time.perf_counter()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        for _ in range(4):
            batch = list(pool.map(pressured_submit, range(512)))
            results.extend(batch)
            if any(code == 503 for code, _, _ in results):
                break
    require(results, "pressure driver submitted no requests")
    failed = sum(code == 503 for code, _, _ in results)
    durations = sorted(elapsed for _, _, elapsed in results)
    with open(refs_path, "w", encoding="utf-8") as refs:
        for code, receipt, _ in results:
            if code == 202:
                reference, token = receipt
                refs.write(json.dumps({"reference": reference, "receipt_token": token}) + "\n")
    outcome = "observed fail-closed responses" if failed else "no auth timeout observed; this is not saturation evidence"
    print(
        f"PASS constrained Sentinel pressure: submissions={len(results)}; accepted={len(results)-failed}, "
        f"fail_closed={failed}, p95={durations[int(len(durations)*.95)-1]:.3f}s, "
        f"wall={time.perf_counter()-started:.3f}s; {outcome}"
    )


def verify_references(base, refs_path):
    with open(refs_path, encoding="utf-8") as refs:
        receipts = [receipt_from_body(line) for line in refs]
    for reference, token in receipts:
        check_receipt(base, reference, token)
    print(f"PASS verified {len(receipts)} accepted synthetic receipt(s)")


def save_receipt(base, refs_path):
    code, _, body = submit(base)
    require(code == 202, f"submit HTTP {code}")
    reference, token = receipt_from_body(body)
    check_receipt(base, reference, token)
    with open(refs_path, "w", encoding="utf-8") as refs:
        json.dump({"reference": reference, "receipt_token": token}, refs)
    print("PASS one synthetic receipt was issued and verified")


def request_audit_id(headers):
    request_id = headers.get("X-Mirage-Request-ID", "-")
    return request_id if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id) else "-"


def begin_lost_retry(base, private_path):
    key = secrets.token_hex(32)
    req = urllib.request.Request(base + "/api/requests", data=b'{"kind":"payment-status"}',
                                 headers={"Content-Type": "application/json", "Idempotency-Key": key})
    with OPENER.open(req, timeout=3) as response:
        require(response.status == 202, f"initial keyed submission HTTP {response.status}")
        replayed = response.headers.get("Idempotency-Replayed")
        require(replayed == "false", "initial keyed submission was not marked as a creation")
        request_id = request_audit_id(response.headers)
        require(request_id != "-", "initial keyed submission lacks an audit ID")
        # Close before reading the response body. The driver has no receipt.
    with os.fdopen(os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as state:
        json.dump({"key": key, "request_id": request_id, "replayed": replayed}, state)


def recover_lost_retry(base, private_path):
    initial = json.loads(Path(private_path).read_text())
    require(re.fullmatch(r"[0-9a-f]{64}", initial["key"]), "invalid private retry state")
    headers = {"Content-Type": "application/json", "Idempotency-Key": initial["key"]}
    print("initial", initial["request_id"], 202, initial["replayed"])
    recovered = None
    for stage, kind, expected in (("recovered", "payment-status", 202),
                                  ("replayed", "payment-status", 202),
                                  ("conflict", "general-status", 409)):
        time.sleep(0.5)
        code, response_headers, body = request(base, "/api/requests", json.dumps({"kind": kind}).encode(), headers)
        require(code == expected and response_headers.get("Cache-Control") == "no-store", f"{stage} retry HTTP {code}")
        replayed = response_headers.get("Idempotency-Replayed", "-")
        require(replayed == ("true" if code == 202 else "-"), f"{stage} retry has an unexpected replay marker")
        request_id = request_audit_id(response_headers)
        require(request_id != "-", f"{stage} retry lacks an audit ID")
        if stage == "recovered":
            recovered = receipt_from_body(body)
        if stage == "replayed":
            require(receipt_from_body(body) == recovered, "repeat submission returned a different receipt")
        print(stage, request_id, code, replayed)
    time.sleep(0.5)
    check_receipt(base, *recovered)


def verify_retry_audit(directory, gateway_log):
    expected = {}
    stages = []
    for line in (directory / "pool-retry-attempts.txt").read_text().splitlines():
        stage, request_id, code, replayed = line.split()
        stages.append((stage, code, replayed))
        require(request_id not in expected, "duplicate retry audit ID")
        expected[request_id] = code
    require(stages == [("initial", "202", "false"), ("recovered", "202", "true"),
                       ("replayed", "202", "true"), ("conflict", "409", "-")],
            "missing retry attempt evidence")
    matching = {}
    for line in gateway_log:
        row = re.fullmatch(r"request_id=([A-Za-z0-9._-]+) method=POST path_class=synthetic_api status=(202|409)"
                           r" decision=allow upstream_status=(202|409)", line.rstrip("\n"))
        if row and row[1] in expected:
            require(row[1] not in matching and row[2] == row[3] == expected[row[1]], "contradictory retry audit")
            matching[row[1]] = line
    require(matching.keys() == expected.keys(), "some retry attempts lack gateway records")
    (directory / "pool-retry-audit.txt").write_text("".join(matching[key] for key in expected))
    print("PASS explicitly retried a submission after discarding its response body, recovered one receipt, and rejected a conflicting payload")


def protected_probe(base, *, strict_outage=False):
    return protected_observation(base, strict_outage=strict_outage)[0]


def protected_observation(base, *, strict_outage, receipt=None, submission=False):
    path = "/"
    request_headers = {"User-Agent": "MIRAGE-continuity-observer"}
    if receipt is not None:
        reference, token = receipt
        path = "/api/requests/" + reference
        request_headers["Authorization"] = "Bearer " + token
    try:
        if submission:
            code, headers, body = submit(base, timeout=3)
        else:
            code, headers, body = request(base, path, headers=request_headers, timeout=3)
    except (OSError, http.client.HTTPException):
        return "transport", "-", None
    request_id = request_audit_id(headers)
    if submission and code == 202:
        try:
            issued = receipt_from_body(body)
        except (ValueError, RuntimeError):
            return "unexpected", request_id, None
        return ("ok", request_id, issued) if headers.get("Cache-Control") == "no-store" else ("unexpected", request_id, None)
    if not submission and code == 200:
        if receipt is None:
            valid = b"Protected demo service" in body
        else:
            valid = headers.get("Cache-Control") == "no-store" and receipt_state_matches(body)
        return ("ok" if valid else "unexpected"), request_id, None
    marked_outage = code == 503 and headers.get("X-Mirage-Outage-Policy") == "fail_closed"
    expected_outage = headers.get("Retry-After") == "30" and b"MIRAGE Sentinel is unavailable." in body
    if marked_outage and (expected_outage or not strict_outage):
        return "fail_closed", request_id, None
    return "unexpected", request_id, None


def observe_pool(base, phase):
    # Thirty half-second-spaced samples span the configured 10-second DNS
    # validity window while staying below the candidate's 3 r/s edge budget.
    count = 3 if phase == "unavailable" else 30
    outcomes = []
    started = time.monotonic()
    first_protected = None
    for _ in range(count):
        if outcomes:
            time.sleep(0.5)
        outcome = protected_probe(base, strict_outage=True)
        elapsed = time.monotonic() - started
        if outcome == "ok" and first_protected is None:
            first_protected = elapsed
        outcomes.append(outcome)
        require(outcome in ("ok", "fail_closed"), f"pool {phase}: {outcome} response")
        require(elapsed < 45, f"pool {phase}: sampling deadline exceeded")
    fields = " ".join(f"{label}={outcomes.count(label)}" for label in ("ok", "fail_closed"))
    sequence = ",".join(outcomes)
    first = "none" if first_protected is None else f"{first_protected:.3f}"
    print(f"Pool observations: phase={phase} {fields} elapsed_s={elapsed:.3f} "
          f"first_protected_s={first} sequence={sequence}")
    if phase == "unavailable":
        require(outcomes == ["fail_closed"] * count, "complete pool outage reached the protected origin")
        return
    require(outcomes[-5:] == ["ok"] * 5, f"pool {phase}: protected responses did not stabilize")


def verify_outage_policy(base, policy):
    retry, message = {
        "fail_closed": ("30", b"MIRAGE Sentinel is unavailable."),
        "degraded": ("60", b"published alternative support route"),
    }[policy]
    for operation, exchange in (("landing", lambda: request(base, "/")), ("submission", lambda: submit(base))):
        started = time.monotonic()
        code, headers, body = exchange()
        require(code == 503 and headers.get("X-Mirage-Outage-Policy") == policy and headers.get("Retry-After") == retry
                and message in body, f"{operation} failed the {policy} response contract")
        request_id = request_audit_id(headers)
        require(request_id != "-", "outage response lacks an audit ID")
        print(f"PASS outage_policy={policy} operation={operation} status={code} retry_after={retry} "
              f"elapsed_s={time.monotonic() - started:.3f} request_id={request_id}")


def verify_outage_audit(observations, gateway_log):
    expected = {}
    for line in observations.read_text().splitlines():
        fields = dict(item.split("=", 1) for item in line.split()[1:])
        request_id = fields["request_id"]
        require(request_id not in expected, "duplicate client outage audit ID")
        expected[request_id] = fields["operation"]
    require(sorted(expected.values()) == ["landing", "submission"], "missing client outage observations")
    matched = {}
    for line in gateway_log:
        if not line.startswith("request_id="):
            continue
        request_id = line.split()[0].removeprefix("request_id=")
        if request_id not in expected:
            continue
        row = re.fullmatch(r"request_id=([A-Za-z0-9._-]+) method=(GET|POST) path_class=(root|synthetic_api)"
                           r" status=503 decision=unavailable upstream_status=-", line.rstrip("\n"))
        operation = ("GET", "root") if expected[request_id] == "landing" else ("POST", "synthetic_api")
        require(row and request_id not in matched and row.group(2, 3) == operation, "gateway outage audit differs from client result")
        matched[request_id] = line
    require(matched.keys() == expected.keys(), "gateway outage audit did not confirm absence of origin status")
    observations.with_suffix(".audit.txt").write_text("".join(matched[key] for key in expected))
    print("PASS matched the two outage responses to gateway records without a recorded content-upstream status")


def observe_replacement(base, refs_path, partner):
    receipt = receipt_from_body(Path(refs_path).read_text())
    stop = False
    ready = threading.Barrier(2, timeout=3)

    def sample(kind):
        ready.wait()
        start = time.monotonic_ns()
        outcome, request_id, issued = protected_observation(
            base, strict_outage=True, receipt=receipt if kind == "synthetic_api" else None, submission=kind == "submit")
        return (start, time.monotonic_ns(), outcome, request_id, kind), issued

    def stop_sampling(_signum, _frame):
        nonlocal stop
        stop = True
        # Let the current request finish, then terminate even if the HTTP
        # operation stalls. SIGALRM uses the default process action.
        signal.alarm(4)

    signal.signal(signal.SIGTERM, stop_sampling)
    signal.alarm(105)
    journal = nullcontext()
    if partner == "submit":
        path = Path(refs_path).with_name(".transition-receipts")
        journal = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8")
    with journal as receipts, concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        batch = 0
        while not stop:
            next_batch = time.monotonic() + 1
            batch += 1
            samples = sorted(workers.map(sample, (partner, "synthetic_api")))
            if receipts is not None:
                for row, issued in samples:
                    if issued is not None:
                        reference, token = issued
                        receipts.write(json.dumps({"request_id": row[3], "reference": reference, "receipt_token": token}) + "\n")
                receipts.flush()
            print(json.dumps([batch, [row for row, _ in samples]]), flush=True)
            if not stop:
                time.sleep(max(0, next_batch - time.monotonic()))
    signal.alarm(0)


def verify_replacement(directory, gateway_log, partner):
    markers = [line.split() for line in (directory / "pool-transition-events.txt").read_text().splitlines()]
    phases = ("scale", "drain", "retire", "restore")
    require([label for label, _ in markers] == [f"{phase}_{boundary}" for phase in phases
                                              for boundary in ("start", "end")], "incomplete replacement event timeline")
    times = [int(timestamp) for _, timestamp in markers]
    require(times == sorted(set(times)), "invalid replacement event ordering")
    scale_start, restore_end = times[0], times[-1]
    batches = {}
    observations = {}
    for record in (directory / "pool-transition-samples.txt").read_text().splitlines():
        batch, pair = json.loads(record)
        require(batch not in batches, "duplicate replacement batch")
        batches[batch] = []
        for start, end, outcome, request_id, kind in pair:
            require(0 < start <= end, "invalid replacement sample times")
            require(outcome in ("ok", "fail_closed"), f"replacement sample saw {outcome}")
            require(request_id != "-" and request_id not in observations, "missing or duplicate replacement audit ID")
            batches[batch].append((start, end, outcome, kind))
            observations[request_id] = (kind, outcome)
    require(list(batches) == list(range(1, len(batches) + 1)), "replacement batches are missing or out of order")
    previous_end = 0
    for pair in batches.values():
        require(len(pair) == 2 and {row[3] for row in pair} == {partner, "synthetic_api"}, "invalid replacement pair")
        require(min(row[0] for row in pair) > previous_end, "replacement batches overlapped")
        previous_end = max(row[1] for row in pair)
    samples = [row for pair in batches.values() for row in pair]
    require(batches and all(end < scale_start and outcome == "ok" for _, end, outcome, _ in batches[1]),
            "replacement sampling did not begin with both journeys healthy")
    require(len(samples) >= 6 and all(start > restore_end and outcome == "ok" for start, _, outcome, _ in samples[-6:]),
            "replacement journeys did not stabilize after DNS restoration")
    require(min(row[0] for row in list(batches.values())[-1]) - restore_end >= 10_000_000_000,
            "replacement sampling did not span the DNS validity window")

    audit = {}
    for line in gateway_log:
        match = re.fullmatch(
            r"request_id=([A-Za-z0-9._-]{1,128}) method=(GET|POST) path_class=(root|synthetic_api) status=([0-9]{3})"
            r" decision=([a-z_]+) upstream_status=([0-9]{3}|-)", line.rstrip("\n"))
        if not match or match[1] not in observations:
            continue
        request_id, method, path, status, decision, upstream = match.groups()
        require(request_id not in audit, "duplicate gateway record for a replacement sample")
        expected_kind, outcome = observations[request_id]
        expected_route = ("POST", "synthetic_api") if expected_kind == "submit" else ("GET", expected_kind)
        require((method, path) == expected_route, "gateway method or path class contradicts the replacement response")
        ok_code = "202" if expected_kind == "submit" else "200"
        expected = (ok_code, "allow", ok_code) if outcome == "ok" else ("503", "unavailable", "-")
        require((status, decision, upstream) == expected, "gateway record contradicts the replacement response")
        audit[request_id] = line
    require(audit.keys() == observations.keys(), "gateway audit is missing replacement samples")
    (directory / "pool-transition-audit.txt").write_text("".join(audit[key] for key in observations))
    overlaps = []
    for index, phase in enumerate(phases):
        phase_start, phase_end = times[index * 2:index * 2 + 2]
        concurrent_pairs = sum(max(a[0], b[0], phase_start) < min(a[1], b[1], phase_end)
                               for a, b in batches.values())
        require(concurrent_pairs > 0, f"replacement observer missed concurrent requests in the {phase} window")
        overlaps.append(f"{phase}_concurrent_pairs={concurrent_pairs}")
    success_starts = {kind: [start for start, _, outcome, path in samples if outcome == "ok" and path == kind]
                      for kind in (partner, "synthetic_api")}
    max_gap = max(b - a for starts in success_starts.values() for a, b in zip(starts, starts[1:]))
    outage_latencies = [end - start for start, end, outcome, _ in samples if outcome == "fail_closed"]
    max_outage_latency = max(outage_latencies) / 1e9 if outage_latencies else None
    outage_latency = "none" if max_outage_latency is None else f"{max_outage_latency:.3f}"
    print(f"Replacement transition: {partner}_ok={len(success_starts[partner])} receipt_ok={len(success_starts['synthetic_api'])} "
          f"fail_closed={len(outage_latencies)} "
          f"{' '.join(overlaps)} "
          f"longest_sampled_success_gap_s={max_gap / 1e9:.3f} max_fail_closed_response_s={outage_latency}")
    require(not outage_latencies, "planned replacement produced sampled fail-closed responses")


def verify_transition_receipts(base, directory):
    expected = set()
    for line in (directory / "pool-transition-samples.txt").read_text().splitlines():
        _, pair = json.loads(line)
        expected.update(request_id for _, _, outcome, request_id, kind in pair if outcome == "ok" and kind == "submit")
    require(expected, "no accepted transition submissions to verify")
    original, original_token = receipt_from_body((directory / ".pool-receipt").read_text())
    references = {original}
    tokens = {original_token}
    receipts = []
    for line in (directory / ".transition-receipts").read_text().splitlines():
        item = json.loads(line)
        reference, token = receipt_from_body(line)
        require(item["request_id"] in expected and reference not in references and token not in tokens,
                "duplicate or unmatched transition receipt")
        expected.remove(item["request_id"])
        references.add(reference)
        tokens.add(token)
        receipts.append((reference, token))
    require(not expected, "accepted submissions are missing transition receipts")
    for reference, token in receipts:
        time.sleep(0.5)
        check_receipt(base, reference, token)
    print(f"PASS verified {len(receipts)} distinct receipts from submissions accepted during replacement")


def observe_rollback(base):
    # One request at a time with a 200 ms pause and separate accounting for
    # an edge response versus a failure to obtain a complete response.
    stop = False

    def stop_sampling(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, stop_sampling)
    counts = dict(ok=0, fail_closed=0, transport=0, unexpected=0)
    started = time.monotonic()
    previous_ok = None
    longest_success_gap = 0.0
    longest_unavailable_streak = 0
    streak = 0

    while True:
        finishing = stop
        sample_time = time.monotonic()
        outcome = protected_probe(base)
        counts[outcome] += 1
        if previous_ok is None:
            require(outcome == "ok", "rollback observer did not start on a healthy origin")
            print("READY", flush=True)
        if outcome == "ok":
            if previous_ok is not None:
                longest_success_gap = max(longest_success_gap, sample_time - previous_ok)
            previous_ok = sample_time
            streak = 0
        else:
            streak += 1
            longest_unavailable_streak = max(longest_unavailable_streak, streak)
        if finishing:
            break
        require(time.monotonic() - started < 150, "rollback observer exceeded its time budget")
        time.sleep(0.2)
    fields = " ".join(f"{label}={total}" for label, total in counts.items())
    print(f"Rollback observations: {fields} longest_unavailable_streak={longest_unavailable_streak} "
          f"longest_sampled_success_gap_s={longest_success_gap:.3f}")
    require(outcome == "ok" and counts["unexpected"] == 0,
            "rollback observer saw an unexpected response or ended before recovery")


def main(argv):
    if len(argv) == 3 and argv[1] == "verify-outage-audit":
        verify_outage_audit(Path(argv[2]), sys.stdin)
        return
    if len(argv) == 3 and argv[1] == "verify-retry-audit":
        verify_retry_audit(Path(argv[2]), sys.stdin)
        return
    if len(argv) == 4 and argv[1] == "verify-replacement" and argv[3] in ("root", "submit"):
        verify_replacement(Path(argv[2]), sys.stdin, argv[3])
        return
    if len(argv) not in (3, 4, 5):
        raise SystemExit("usage: continuity-journey.py http://127.0.0.1:<port> {journey|pressure|save-receipt|verify-references|observe-rollback|observe-pool} [refs-path-or-phase]")
    base = local_loopback_base(argv[1])
    mode = argv[2]
    if mode == "journey" and len(argv) == 3:
        journey(base)
        return
    if mode == "observe-rollback" and len(argv) == 3:
        observe_rollback(base)
        return
    if mode == "observe-replacement" and len(argv) == 5 and argv[4] in ("root", "submit"):
        observe_replacement(base, argv[3], argv[4])
        return
    if mode == "verify-transition-receipts" and len(argv) == 4:
        verify_transition_receipts(base, Path(argv[3]))
        return
    if mode == "begin-lost-retry" and len(argv) == 4:
        begin_lost_retry(base, argv[3])
        return
    if mode == "recover-lost-retry" and len(argv) == 4:
        recover_lost_retry(base, argv[3])
        return
    if mode == "observe-pool" and len(argv) == 4 and argv[3] in ("survivor", "unavailable", "restarted", "replaced"):
        observe_pool(base, argv[3])
        return
    if mode == "verify-outage-policy" and len(argv) == 4 and argv[3] in ("fail_closed", "degraded"):
        verify_outage_policy(base, argv[3])
        return
    if mode == "pressure" and len(argv) == 4:
        pressure(base, argv[3])
        return
    if mode == "save-receipt" and len(argv) == 4:
        save_receipt(base, argv[3])
        return
    if mode == "verify-references" and len(argv) == 4:
        verify_references(base, argv[3])
        return
    raise SystemExit("invalid continuity mode or arguments")


if __name__ == "__main__":
    main(sys.argv)

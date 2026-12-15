"""Compare edge throttling and Sentinel shadow decisions for loopback demo journeys."""

import collections
import concurrent.futures
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def observe(port, step, user, receipt):
    reference, token = receipt if receipt else ("", "")
    method, path = {
        "landing": ("GET", "/journey"),
        "submit": ("POST", "/api/requests"),
        "lookup": ("GET", f"/api/requests/{reference}"),
    }[step]
    headers = {"Host": "localhost"}
    if user % 2 == 0:
        headers["User-Agent"] = "MIRAGE-benign-journey"
    if step == "lookup":
        headers["Authorization"] = "Bearer " + token
    data = None
    if step == "submit":
        data = b'{"kind":"payment-status"}'
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, data, headers)
        response = conn.getresponse()
        body = response.read()
        request_id = response.getheader("X-Mirage-Request-ID")
        require(request_id and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id), f"{step}: missing audit ID")
        if response.status == 429:
            require(response.getheader("X-Mirage-Edge-Limit") == "rate", f"{step}: unexpected 429 source")
        else:
            require(response.status == (202 if step == "submit" else 200), f"{step}: HTTP {response.status}")
            if step == "landing":
                require(b"Submit synthetic request" in body, "landing content missing")
            elif step == "submit":
                payload = json.loads(body)
                reference, token = payload["reference"], payload["receipt_token"]
                require(re.fullmatch(r"[0-9a-f]{32}", reference) and re.fullmatch(r"[0-9a-f]{64}", token),
                        "invalid demo receipt")
                receipt = reference, token
            else:
                payload = json.loads(body)
                require(payload["status"] == "received" and payload["kind"] == "payment-status",
                        "lookup returned unexpected demo state")
        return request_id, response.status, receipt
    finally:
        conn.close()


def audit_records(service, ids, container=None, tail=256):
    command = (["docker", "logs", "--tail", str(tail), container] if container else
               ["docker", "compose", "logs", "--no-color", "--no-log-prefix", "--tail", str(tail), service])
    raw = subprocess.check_output(command, text=True, timeout=5)
    records = {}
    for line in raw.splitlines():
        if service == "sentinel" and line.startswith("{"):
            fields = json.loads(line)
        elif service == "edge" and line.startswith("request_id="):
            fields = dict(field.split("=", 1) for field in line.split())
        else:
            continue
        request_id = fields.get("request_id")
        if request_id in ids:
            require(request_id not in records, f"{service}: duplicate audit ID")
            records[request_id] = fields
    return records


def sentinel_peers(expected):
    ids = subprocess.check_output(
        ["docker", "compose", "ps", "--status", "running", "-q", "sentinel"], text=True, timeout=5
    ).split()
    require(len(ids) == expected and len(set(ids)) == expected, "unexpected count of running Sentinel replicas")
    require(all(re.fullmatch(r"[0-9a-f]{64}", member) for member in ids), "invalid Sentinel container ID")
    peers = {}
    for container in sorted(ids):
        address, = subprocess.check_output(
            ["docker", "inspect", "--format",
             '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}', container],
            text=True, timeout=5,
        ).split()
        address = ipaddress.IPv4Address(address)
        require(address.is_private and not address.is_loopback and not address.is_link_local and not address.is_unspecified,
                "Sentinel replica does not have a private bridge address")
        peers[container] = str(address)
    require(len(set(peers.values())) == expected, "Sentinel replicas share a bridge address")
    return peers


def shadow_counters(address):
    raw = subprocess.check_output(
        ["docker", "compose", "exec", "-T", "gateway", "sh", "-ceu",
         'wget -q -O - --header="X-Mirage-Gateway-Key: $MIRAGE_GATEWAY_TOKEN" "http://$1:8080/metrics"',
         "sh", address],
        text=True, timeout=5,
    )
    counters = {}
    identity = None
    for line in raw.splitlines():
        policy = re.fullmatch(
            r'mirage_sentinel_policy_info\{build_id="([^"]+)",policy_id="(sha256-[0-9a-f]+)",'
            r'policy_schema_version="([^"]+)"\} 1', line,
        )
        if policy:
            require(identity is None, "duplicate Sentinel policy identity")
            identity = policy.groups()
        match = re.fullmatch(
            r'mirage_sentinel_policy_decisions_total\{mode="shadow",decision="allow",'
            r'would_decide="(allow|deceive|deny)"\} ([0-9]+)', line,
        )
        if match:
            require(match[1] not in counters, "duplicate policy metric series")
            counters[match[1]] = int(match[2])
    require(counters.keys() == {"allow", "deceive", "deny"}, "incomplete Sentinel shadow counters")
    require(identity is not None, "missing Sentinel policy identity")
    return identity, counters


def policy_identity(snapshots):
    identities = {identity for identity, _ in snapshots.values()}
    require(len(identities) == 1, "Sentinel replicas disagree on policy identity")
    build, policy_id, schema = identities.pop()
    expected_build = os.environ.get("MIRAGE_REPLAY_EXPECTED_BUILD")
    require(not expected_build or build == expected_build, "unexpected Sentinel build ID")
    return build, policy_id, schema


def recorded_peers(path):
    return dict(line.split() for line in Path(path).read_text().splitlines())


def verify_drain(directory, retired, partner):
    overlap = recorded_peers(directory / "pool-members-overlap.txt")
    require(len(overlap) == 3 and retired in overlap, "invalid pool membership for drain verification")
    require(sentinel_peers(3) == overlap, "live pool changed during the drain")
    approved = overlap.keys() - {retired}
    started = time.monotonic_ns()
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        observations = {}
        rows = (directory / "pool-transition-samples.txt").read_text().splitlines(keepends=True)
        for row in rows:
            if not row.endswith("\n"):
                break
            _, pair = json.loads(row)
            if any(sample[0] < started for sample in pair):
                continue
            require(len(pair) == 2 and {sample[4] for sample in pair} == {partner, "synthetic_api"},
                    "drain sample batch did not contain both routes")
            for _, _, outcome, request_id, _ in pair:
                require(outcome == "ok" and request_id != "-", "drained gateway returned an invalid response")
            if max(sample[0] for sample in pair) < min(sample[1] for sample in pair):
                for _, _, outcome, request_id, _ in pair:
                    require(request_id not in observations, "duplicate drain sample audit ID")
                    observations[request_id] = outcome
        if observations:
            audits = {peer: audit_records("sentinel", observations, peer) for peer in overlap}
            require(not audits[retired], "drained gateway sent a request to the retiring Sentinel")
            if all(audits[peer] for peer in approved):
                seen = set()
                for peer in sorted(approved):
                    records = audits[peer]
                    require(not seen.intersection(records), "multiple approved Sentinels evaluated a drain sample")
                    require(all(event["mode"] == "shadow" and event["decision"] == "allow"
                                and event["would_decide"] == "allow" for event in records.values()),
                            "drain sample received an unexpected Sentinel decision")
                    seen.update(records)
                if seen == observations.keys():
                    for peer in sorted(approved):
                        print(f"PASS drained gateway served through {peer} request_ids={','.join(sorted(audits[peer]))}")
                    return
        time.sleep(0.25)
    raise RuntimeError("drained gateway did not prove both approved Sentinels served requests")


def replay(port, mode, replicas=1):
    peers = sentinel_peers(replicas)
    expected = os.environ.get("MIRAGE_REPLAY_EXPECTED_MEMBERS")
    require(not expected or peers == recorded_peers(expected), "replay membership differs from the recorded pool")
    before = {peer: shadow_counters(address) for peer, address in peers.items()}
    build, policy_id, schema = policy_identity(before)
    users = dict.fromkeys(range(8))
    observations = {}
    for step in ("landing", "submit", "lookup"):
        next_users = {}
        for user, receipt in users.items():
            request_id, status, receipt = observe(port, step, user, receipt)
            require(request_id not in observations, "duplicate response audit ID")
            observations[request_id] = (step, status)
            if status != 429:
                next_users[user] = receipt
        users = next_users
        if step != "lookup":
            time.sleep(1.2)

    forwarded = {key for key, (_, code) in observations.items() if code != 429}
    for _ in range(5):
        edge = audit_records("edge", observations)
        records_by_peer = {peer: audit_records("sentinel", observations, peer) for peer in peers}
        sentinel = {}
        for records in records_by_peer.values():
            require(not (sentinel.keys() & records.keys()), "multiple Sentinel replicas evaluated one request")
            sentinel.update(records)
        if edge.keys() == observations.keys() and forwarded <= sentinel.keys():
            break
        time.sleep(0.2)
    require(edge.keys() == observations.keys(), "incomplete edge audit records")
    require(sentinel.keys() == forwarded, "Sentinel audit does not match requests forwarded by edge")
    require(sentinel_peers(replicas) == peers, "Sentinel membership changed during replay")
    delta = collections.Counter()
    for index, (peer, address) in enumerate(peers.items(), start=1):
        identity, after = shadow_counters(address)
        require(identity == (build, policy_id, schema), "Sentinel policy identity changed during replay")
        counts = {action: after[action] - before[peer][1][action] for action in after}
        require(all(value >= 0 for value in counts.values()), "Sentinel counter reset during replay")
        require(counts["allow"] > 0, f"Sentinel replica {index} did not evaluate any replay requests")
        records = records_by_peer[peer]
        require(sum(counts.values()) == len(records), "replica counter delta differs from its correlated audit events")
        require(all((event["build_id"], event["policy_id"], event["policy_schema_version"]) == identity
                    for event in records.values()), "replica audit and metrics disagree on policy identity")
        delta.update(counts)
        print(f"mode={mode} replica={index} sentinel_evaluations={len(records)} container={peer} "
              f"build={build} policy={policy_id} schema={schema} request_ids={','.join(sorted(records))}")
    require(delta == {"allow": len(forwarded), "deceive": 0, "deny": 0},
            f"Sentinel shadow counter changes do not match replay: {delta}")

    counts = collections.Counter()
    for request_id, (step, status) in observations.items():
        edge_event = edge[request_id]
        require(edge_event["status"] == str(status), f"{step}: edge/response status mismatch")
        counts[step, "requests"] += 1
        if edge_event["limit_req"] == "REJECTED_DRY_RUN":
            counts[step, "dry_run"] += 1
            require(mode == "on" and status != 429, f"{step}: invalid dry-run outcome")
        if status == 429:
            counts[step, "edge_429"] += 1
            require(mode == "off" and edge_event["limit_req"] == "REJECTED", f"{step}: missing rejection audit")
            continue
        event = sentinel[request_id]
        require(event["mode"] == "shadow" and event["decision"] == "allow" and event["would_decide"] == "allow",
                f"{step}: unexpected Sentinel decision for benign journey")
        counts[step, "rate_signal"] += "request_rate_threshold" in event["reasons"]

    require(sum(counts[step, "rate_signal"] for step in ("landing", "submit", "lookup")) > 0,
            "replay did not exercise Sentinel rate scoring")
    if mode == "on":
        require(len(users) == 8 and counts["landing", "dry_run"] > 0, "dry-run did not preserve all journeys under pressure")
    else:
        require(0 < len(users) < 8 and counts["landing", "edge_429"] > 0,
                "enforcement did not demonstrate both throttling and journey completion")
    for step in ("landing", "submit", "lookup"):
        print(f"mode={mode} step={step} attempts={counts[step, 'requests']} "
              f"edge_429={counts[step, 'edge_429']} edge_would_429={counts[step, 'dry_run']} "
              f"sentinel_rate_signals={counts[step, 'rate_signal']} sentinel_would_enforce=0")
    print(f"PASS mode={mode} completed={len(users)}/8 with edge and Sentinel audit attribution")


def resource_sample(services):
    start = time.monotonic()
    rows = subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{.Container}} {{.CPUPerc}} {{.MemPerc}}", *services],
        text=True, timeout=12,
    ).splitlines()
    usage = {}
    for row in rows:
        container, cpu, memory = row.split()
        require(container in services and container not in usage, "unexpected resource sample container")
        require(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?%", cpu) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?%", memory),
                "invalid Docker resource percentages")
        usage[container] = {"service": services[container], "cpu_percent": float(cpu[:-1]),
                            "memory_limit_percent": float(memory[:-1])}
    require(usage.keys() == services.keys(), "incomplete local resource sample")
    return start, time.monotonic(), usage


def capacity_batch(port, rate, receipt, services):
    steps = ("landing", "submit", "lookup")
    count = rate * 4

    def measure(index):
        step = steps[index % len(steps)]
        start = time.monotonic()
        request_id, status, issued = observe(port, step, index, receipt)
        return start, time.monotonic(), request_id, step, status, issued if step == "submit" and status == 202 else None

    pending = set()
    futures = []
    with (concurrent.futures.ThreadPoolExecutor(max_workers=8) as requests,
          concurrent.futures.ThreadPoolExecutor(max_workers=1) as monitor):
        release = time.monotonic()
        for index in range(count):
            time.sleep(max(0, release - time.monotonic()))
            pending = {future for future in pending if not future.done()}
            require(len(pending) < 8, "capacity probe exceeded its in-flight request budget")
            if index == count // 4:
                resources = monitor.submit(resource_sample, services)
            release = time.monotonic() + 1 / rate
            future = requests.submit(measure, index)
            pending.add(future)
            futures.append(future)
        samples = sorted(future.result() for future in futures)
        resource_start, resource_end, usage = resources.result()
    first = samples[0][0]
    last = max(sample[1] for sample in samples)
    require(first <= resource_start < resource_end <= last, "local resource sample fell outside measured traffic")
    actual = (count - 1) / (samples[-1][0] - first)
    require(actual >= rate * 0.98, "capacity probe did not reach 98% of its scheduled rate")
    return samples, actual, usage, resource_end - resource_start


def capacity_audit(samples, peers, tail=256):
    observations = {row[2]: (row[3], row[4]) for row in samples}
    require(len(observations) == len(samples), "capacity probe received duplicate request IDs")
    forwarded = {key for key, (_, status) in observations.items() if status != 429}
    for _ in range(5):
        edge = audit_records("edge", observations, tail=tail)
        policy = {}
        replicas = {}
        for peer in peers:
            records = audit_records("sentinel", observations, peer, tail=tail)
            require(not (policy.keys() & records.keys()), "duplicate capacity policy decision")
            policy.update(records)
            replicas.update((key, peer) for key in records)
        if edge.keys() == observations.keys() and policy.keys() == forwarded:
            break
        time.sleep(0.1)
    require(edge.keys() == observations.keys() and policy.keys() == forwarded, "capacity audit does not match client outcomes")
    require(set(replicas.values()) == set(peers), "capacity traffic did not exercise both Sentinel replicas")
    for key, (step, status) in observations.items():
        event = edge[key]
        require(event["status"] == str(status)
                and event["method"] == ("POST" if step == "submit" else "GET")
                and event["path_class"] == ("journey" if step == "landing" else "synthetic_api"),
                "capacity edge audit contradicts the client response")
        if status == 429:
            require(event["limit_req"] == "REJECTED" and event["limit_conn"] != "REJECTED",
                    "capacity rejection was not attributable to the request limiter")
        else:
            require(policy[key]["mode"] == "shadow" and policy[key]["decision"] == "allow"
                    and policy[key]["would_decide"] == "allow", "capacity request received an unexpected policy decision")
    return edge, replicas


def capacity(port, directory):
    services = {container: service for service, container, _ in
                (line.split() for line in (directory / "capacity-images.txt").read_text().splitlines())}
    peers = sentinel_peers(2)
    require(peers == recorded_peers(directory / "pool-members-after.txt"), "capacity probe pool differs from the restored pair")
    require({container for container, service in services.items() if service == "sentinel"} == peers.keys(),
            "capacity inventory differs from live Sentinel membership")
    _, status, seed = observe(port, "submit", 0, None)
    require(status == 202, "capacity probe could not issue an initial receipt")
    accepted_receipts = []
    with ((directory / "capacity-results.jsonl").open("x", encoding="utf-8") as evidence,
          (directory / "capacity-audit.jsonl").open("x", encoding="utf-8") as audit):
        for label, rate in (("below", 6), ("near_budget", 12), ("over", 24), ("recovery", 6)):
            time.sleep(1)
            samples, actual, usage, resource_duration = capacity_batch(port, rate, seed, services)
            edge, replicas = capacity_audit(samples, peers)
            allowed = [row for row in samples if row[2] in replicas]
            if label == "over":
                require(len(samples) * 0.4 <= len(allowed) <= len(samples) * 0.7,
                        "over-budget probe did not exhibit the expected request shedding range")
            else:
                require(len(allowed) == len(samples), f"edge shed benign traffic in {label} phase")
            durations = sorted((end - start) * 1000 for start, end, *_ in allowed)
            latency = {f"p{percentile}_ms": round(durations[math.ceil(len(durations) * percentile / 100) - 1], 3)
                       for percentile in (50, 95, 99)}
            by_route = {step: {"admitted": sum(row[3] == step and row[4] != 429 for row in samples),
                               "edge_429": sum(row[3] == step and row[4] == 429 for row in samples)}
                        for step in ("landing", "submit", "lookup")}
            require(all(counts["admitted"] for counts in by_route.values()), "a synthetic route received no admissions")
            for start, end, request_id, step, status, _ in samples:
                print(json.dumps({"phase": label, "request_id": request_id, "step": step, "status": status,
                                  "latency_ms": round((end - start) * 1000, 3),
                                  "edge_limit_req": edge[request_id]["limit_req"],
                                  "sentinel": replicas.get(request_id)}), file=audit)
            audit.flush()
            result = {"phase": label, "scheduled_rps": rate, "observed_rps": round(actual, 3),
                      "attempts": len(samples), "admitted": len(allowed), "edge_429": len(samples) - len(allowed),
                      "admitted_latency": latency, "by_route": by_route, "sentinel_evaluations": dict(collections.Counter(replicas.values())),
                      "docker_stats": usage,
                      "docker_stats_call_duration_s": round(resource_duration, 3)}
            print(json.dumps(result), file=evidence, flush=True)
            print(f"Capacity {label}: offered={actual:.2f} r/s admitted={len(allowed)}/{len(samples)} "
                  f"edge_429={result['edge_429']} p95_ms={latency['p95_ms']}")
            accepted_receipts.extend(row[5] for row in allowed if row[5] is not None)
    require(sentinel_peers(2) == peers, "capacity probe membership changed")
    require(len({reference for reference, _ in accepted_receipts}) == len(accepted_receipts),
            "capacity submissions returned a duplicate reference")
    time.sleep(1)
    for receipt in accepted_receipts:
        _, status, _ = observe(port, "lookup", 0, receipt)
        require(status == 200, "accepted capacity submission did not have a retrievable receipt")
        time.sleep(0.15)
    print(f"PASS recovered {len(accepted_receipts)} receipts after mixed-load calibration")


def capacity_peers(directory):
    clients = {label: (container, address) for label, container, address in
               (line.split() for line in (directory / "capacity-peers.txt").read_text().splitlines())}
    require(clients.keys() == {"a", "b"} and len({container for container, _ in clients.values()}) == 2
            and len({address for _, address in clients.values()}) == 2,
            "candidate requires two distinct client endpoints")
    for container, address in clients.values():
        ip = ipaddress.IPv4Address(address)
        require(re.fullmatch(r"[0-9a-f]{64}", container) and ip.is_private
                and not (ip.is_loopback or ip.is_unspecified or ip.is_link_local), "invalid candidate client inventory")

    phases = (("below", (3, 3)), ("over", (11, 13)), ("recovery", (3, 3)))
    observed = {}
    all_samples = []
    for phase, rates in phases:
        by_client = {}
        for (label, (_, address)), rate in zip(sorted(clients.items()), rates):
            rows = [json.loads(line) for line in (directory / f"capacity-{phase}-peer-{label}.jsonl").read_text().splitlines()]
            require(len(rows) == 8 * rate and all(row["source"] == address and row["status"] in (200, 429)
                                                  and row["latency_ms"] >= 0 for row in rows),
                    "client sample count, source address, or response differs from the expected profile")
            starts = [row["start_unix_ns"] for row in rows]
            require(starts == sorted(set(starts)) and (len(starts) - 1) * 1e9 / (starts[-1] - starts[0]) >= rate * 0.95,
                    "candidate client did not reach its scheduled load")
            by_client[label] = rows
            all_samples.extend((row["start_unix_ns"], None, row["request_id"], "landing", row["status"], None)
                               for row in rows)
        require(max(rows[0]["start_unix_ns"] for rows in by_client.values())
                - min(rows[0]["start_unix_ns"] for rows in by_client.values()) < 500_000_000,
                "candidate clients did not start close enough to one another")
        observed[phase] = by_client

    peers = sentinel_peers(2)
    require(peers == recorded_peers(directory / "pool-members-after.txt"), "capacity probe pool differs from the restored pair")
    edge, replicas = capacity_audit(all_samples, peers, tail=512)
    with (directory / "capacity-two-peer-summary.jsonl").open("x", encoding="utf-8") as summary:
        for phase, by_client in observed.items():
            requests = [row for rows in by_client.values() for row in rows]
            admitted = sum(row["status"] == 200 for row in requests)
            if phase == "over":
                require(len(requests) * 0.4 <= admitted <= len(requests) * 0.7,
                        "combined load did not produce the expected aggregate shedding")
            else:
                require(admitted == len(requests), f"edge shed traffic in the two-client {phase} phase")
            by_peer = collections.Counter(replicas[row["request_id"]] for row in requests if row["request_id"] in replicas)
            require(set(by_peer) == set(peers), "both Sentinel replicas must evaluate requests in each two-client phase")
            client_counts = {}
            for label, rows in by_client.items():
                count = sum(row["status"] == 200 for row in rows)
                require(count > 0, "a candidate client received no admissions")
                client_counts[label] = {"admitted": count, "observed": len(rows)}
                for row in rows:
                    row["edge_limit_req"] = edge[row["request_id"]]["limit_req"]
                    row["sentinel"] = replicas.get(row["request_id"])
            print(json.dumps({"phase": phase, "clients": client_counts, "sentinel_evaluations": by_peer,
                              "edge_429": len(requests) - admitted, "audit": by_client}), file=summary)
            print(f"Two-client capacity {phase}: admitted={admitted}/{len(requests)} "
                  f"edge_429={len(requests) - admitted} clients={client_counts}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "capacity-peers":
        capacity_peers(Path(sys.argv[2]))
        return
    if len(sys.argv) == 4 and sys.argv[1] == "capacity":
        match = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", sys.argv[2])
        require(match and 1 <= int(match[1]) <= 65535, "capacity probe requires an explicit loopback port")
        capacity(int(match[1]), Path(sys.argv[3]))
        return
    if len(sys.argv) == 5 and sys.argv[1] == "verify-drain" and sys.argv[4] in ("root", "submit"):
        verify_drain(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
        return
    if len(sys.argv) == 3 and sys.argv[1] == "verify-overlap":
        peers = sentinel_peers(3)
        require(peers == recorded_peers(sys.argv[2]), "overlap membership differs from the recorded pool")
        build, policy, schema = policy_identity({peer: shadow_counters(address) for peer, address in peers.items()})
        print(f"PASS three Sentinel peers report matching build={build} policy={policy} schema={schema}")
        return
    match = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", sys.argv[1]) if len(sys.argv) in (3, 4) else None
    if not match or not 1 <= int(match[1]) <= 65535 or sys.argv[2] not in ("on", "off"):
        raise SystemExit("usage: rate-journey-replay.py http://127.0.0.1:<port> {on|off} [2]")
    if len(sys.argv) == 4 and sys.argv[3] != "2":
        raise SystemExit("expected either one replica (default) or two replicas")
    replay(int(match[1]), sys.argv[2], 2 if len(sys.argv) == 4 else 1)


if __name__ == "__main__":
    main()

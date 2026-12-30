# Lantern

![Lantern](docs/assets/lantern-hero.jpg)

![A castle stands above a moat of different animals.](docs/assets/moat.jpg)

The castle is the service. The moat keeps an attack from walking in. A planted credential, a canary file, and a query token are different animals in that water. Any one of them spends that step in Labyrinth or raises the alert. An ordinary caller never presents those values.

```mermaid
flowchart LR
  Caller[Caller presents one value]
  Moat[Moat]
  Caller --> Moat
  Moat -->|ordinary value| Real[Real service]
  Moat -->|planted credential| Dungeon[Labyrinth]
  Moat -->|canary file| Alert[Rampart alert]
  Moat -->|retained copy| Record[Keystone record]
```

**Lantern** is the public name of this gateway. It was published as MIRAGE. Downloaded binaries read `LANTERN_*` environment variables first and still accept the previous `MIRAGE_*` names. The Compose demo still uses `MIRAGE_*`. The Go module path remains `mirage`.

**Lantern is a Go-first defensive deception gateway for local evaluation.**
NGINX applies edge admission limits and delegates risk decisions to Sentinel.
Sentinel scores requests deterministically. The default shadow policy records
what would happen while routing requests to the synthetic protected origin.
Enforcement can route eligible threshold-crossing requests to Labyrinth, an
isolated synthetic decoy. The optional model interface is advisory and sits
outside the request and policy path.

The demonstrated scope is a loopback-only, single-edge Docker Compose
deployment with synthetic traffic and data. Start with the
[reviewer brief](docs/REVIEWER-BRIEF.md) for measured outcomes, evidence limits,
and the requirements for a real-service pilot.

| If you want to… | Start here |
| --- | --- |
| Run the demo | [Local quickstart](#start-locally) |
| Review trust boundaries and failure modes | [Architecture](docs/ARCHITECTURE.md) |
| Reproduce the local evidence | [Readiness evidence](docs/READINESS.md) |
| Review a candidate for GitHub | [Publication and release gates](docs/PUBLICATION.md) |
| Report a security concern | [Security policy](SECURITY.md) |

## Download

GitHub Releases include `lantern-sentinel` and `lantern-demo` for Linux amd64, Linux arm64, Windows amd64, macOS arm64, and macOS amd64. The Docker Compose demo remains the supported local evaluation path.

https://github.com/Protocol-X-01/Lantern/releases

## Start locally

Use a fresh checkout on a Linux host with Docker Compose v2 or later and OpenSSL.
The default port is 8088. Set `MIRAGE_PORT` in `.env` and use that port in
the examples if another service already uses it.

```sh
bash scripts/bootstrap-env.sh
docker compose config --quiet
docker compose up --build --wait
curl -i http://127.0.0.1:8088/
```

The gateway binds to loopback only. Visit `http://127.0.0.1:8088/journey` to submit a dummy payment-status request and check its status. The browser uses the receipt credential in memory without displaying it. API clients receive `reference` and `receipt_token` on submission, then send `Authorization: Bearer <receipt_token>` when querying that reference. A missing or incorrect receipt receives the same HTTP 404 as an unknown reference. The origin stores only a digest of the token. The volatile store holds up to 4,096 records and evicts its oldest record at capacity. Sentinel writes JSON events. Run the first command in one terminal and the second in another.
To stream Sentinel audit logs into Elastic/OpenSearch (`ecs`), `ocsf`, or Splunk (`splunk-hec`), pipe logs through `python3 scripts/audit-to-siem.py --format ecs`. Local stdout is not an evidentiary store. Set `MIRAGE_AUDIT_PATH` to retain a hash-chained copy, then run `sentinel verify-audit --expect-events N --expect-last-hash HEX` on that file. Verification requires `MIRAGE_HMAC_KEY`.
For production deployment behind TLS, add your approved public hostname to `$mirage_edge_route` in `deploy/nginx/edge.conf` and `$mirage_valid_host` in `deploy/nginx/default.conf`, and point `@mirage_protected` to your upstream application service.

```sh
docker compose logs -f sentinel
curl -i http://127.0.0.1:8088/.env
```

By default, the probe is observed and routed to the normal backend. To exercise deception locally, set `MIRAGE_SHADOW=false` and `MIRAGE_ENFORCE=true` in `.env`, then run `docker compose up --wait --no-deps --force-recreate sentinel` on the demo. A path probe alone scores 35, so also use a blank or known scanner User-Agent (25 additional points) to cross the default threshold:

```sh
curl -i -A '' http://127.0.0.1:8088/.env
```

The public `edge` proxy, core gateway, Sentinel and origins use separate internal networks. The public edge holds `MIRAGE_INGRESS_TOKEN` and injects it only over a dedicated internal network. Sentinel and the protected origin require `MIRAGE_GATEWAY_TOKEN`, while the core sends a separate `MIRAGE_LABYRINTH_TOKEN` to the synthetic decoy. Generate all four secrets independently with `openssl rand -hex 32`. The decoy contains only synthetic content and has no published host port.

For an existing installation, add an independently generated `MIRAGE_LABYRINTH_TOKEN` to its private `.env`, then run `docker compose up -d --no-deps --force-recreate gateway labyrinth` and `bash scripts/verify-local-posture.sh`. Rotate any prior credential that may have been exposed before the separation.

Docker builds exclude `.env` and other local runtime artifacts through `.dockerignore`. Keep secrets out of all build arguments, Dockerfiles, source files, and image layers. The currently validated NGINX, Go-builder, and distroless-runtime images are pinned by immutable digest; update a tag and digest together only after a controlled rebuild, scan, and regression run.

Sentinel can decrypt an AES-256-GCM credential at startup when launched with `MIRAGE_ENCRYPTED_GATEWAY_TOKEN` and `MIRAGE_TOKEN_KEY`. The bundled Compose deployment still expects `MIRAGE_GATEWAY_TOKEN` because the gateway and protected origin need the same credential. The proxy enforces a 64 KiB request-body cap. Sentinel's separate large-body score applies above 1 MiB when a deployment supplies that size as trusted metadata; chunked uploads that carry no Content-Length are scored separately (`chunked_upload`), and conflicting Content-Length/Transfer-Encoding framing is scored as a smuggling precursor (`ambiguous_framing_headers`).

To return to shadow, set `MIRAGE_SHADOW=true` and `MIRAGE_ENFORCE=false`
and run `docker compose up --wait --no-deps --force-recreate sentinel` again. Use `docker compose down` to stop
and remove the demo containers. Demo receipts are held in memory.

## Policy and privacy

- `MIRAGE_MINEFIELD_SHA256` is an optional comma-separated list of up to 32 SHA-256 digests. Sentinel compares a presented `Authorization` value, `X-Api-Key`, or `access_key` / `api_key` / `token` / `key` / `secret` / `password` query value with that list. A match adds the reason `minefield`. In enforcement, an eligible `GET` or `HEAD` with no body is sent to Labyrinth, and any other matched request is refused. The planted values are not stored or logged. An empty list deploys the same fast path as before. Shadow mode records `would_decide` and does not divert.
- The default threat policy is shadow mode. Suspicious requests are observed but never diverted. Telemetry records both the effective `decision` and `would_decide`, so operators can estimate diversion impact without routing requests to the decoy. The separate outage policy defaults to `fail_closed`: if Sentinel is unavailable, NGINX returns HTTP 503 with `Retry-After` and `X-Mirage-Outage-Policy: fail_closed`, without forwarding the request to the origin.
- Set `MIRAGE_OUTAGE_POLICY` to `fail_closed` or `degraded` in `.env`, then recreate the gateway. The gateway rejects any other value at startup. The choice is operator-controlled and does not change automatically. `degraded` returns a static 503 support page. General origin forwarding is never used when Sentinel is unavailable.
- This Compose demo has one protected origin and one gateway policy. A multi-service deployment needs a separate, reviewed outage posture for each service/server block. The degraded page is a placeholder; a real service must publish an approved alternate journey, not rely on this text.
- Policy mode is deliberately canonical: shadow is exactly `MIRAGE_SHADOW=true` with `MIRAGE_ENFORCE=false`; enforcement is exactly `MIRAGE_SHADOW=false` with `MIRAGE_ENFORCE=true`. Startup rejects `true/true` and `false/false`. Only threshold-crossing `GET`/`HEAD` requests with no indicated body can be diverted; a threshold-crossing unsafe or body-bearing request instead receives HTTP 403 before either origin receives it. In shadow mode that same request stays on the protected origin while telemetry records `would_decide=deny`. This prevents the local decoy from receiving ordinary form/API submissions, but is not a general access-control, body-inspection, or data-loss-prevention boundary.
- Scoring signals are intentionally small and explainable: sensitive path and query probes (+35 each), encoded traversal patterns checked through up to 64 layers with still-encoded input treated as suspicious (+60), missing/known scanner User-Agent (+25), large uploads at or above 1 MiB when trusted body-length metadata is supplied (+25), chunked transfer encoding that hides body length (+10), conflicting Content-Length and Transfer-Encoding framing (+60, enough to deny on its own in enforcement), literal `..` traversal (+60),, and per-process rate above limit (default +25). The threshold defaults to 60. Startup rejects a rate score equal to or above the threshold, so rate pressure alone can never divert or deny. The default rate contribution intentionally cannot pair with a missing or scanner User-Agent alone to divert a shared-network client; it can escalate a sensitive-path probe to the threshold.
- Rates and scores are in-memory, per Sentinel process and keyed by NGINX's validated direct peer IP. The active rate table is capped at 8,192 clients; when full after reclaiming expired entries, Sentinel evicts the oldest tracked client into a 4,096-entry count-aware ban list (dropping lowest-count entries first) and restores that client's saved count (+1) if it returns, preventing count-reset bypasses under table churn. Multi-replica deployments require shared rate state or consistent peer hashing at the outer edge.
- Gateway request throttling is separate from Sentinel scoring. Two request-rate zones cover one fixed aggregate edge key and one direct peer; they start in NGINX dry-run mode, which records would-be rejections without changing responses. Rate enforcement returns HTTP 429 with `Retry-After: 1` and `X-Mirage-Edge-Limit: rate`; it never routes traffic to the Labyrinth or treats a rate limit as proof of hostile identity. Separate always-on slow-client guards cap 128 connections per peer and 768 aggregate connections by default. A connection-cap 429 sets `X-Mirage-Edge-Limit: connection` but deliberately omits `Retry-After`, because queued request time is not a safe prediction of when a held connection closes. Server-level policy also covers an unapproved Host before its 421 response. Rendered limiter settings are constrained at container startup to `on`/`off` and canonical bounded positive integers, so an invalid environment value is rejected rather than interpreted as NGINX syntax. These controls are shared only across workers of one edge instance; replicas need an edge or shared-control design.
- Sentinel exposes authenticated, internal-only metrics for rate pressure, actual and would-enforce policy decisions, audit drops and write failures, and build/policy identifiers. A bounded background queue keeps slow audit writes off the decision path. Review shadow decision rates together with edge throttling and user-journey outcomes. [Measurement guidance](docs/RATE-SCORING-INVESTIGATION.md#measuring-shadow-decisions)
- Sentinel enforces bounded request headers and server timeouts, exits gracefully on container shutdown, and exposes a health endpoint checked by Compose before the gateway starts.
- Compose caps container memory, CPU, process counts, and JSON log retention.
- NGINX limits auth-subrequest connection/read time and disables retries. The [continuity smoke test](scripts/continuity-smoke.sh) verifies outage responses and recovery; a stopped Sentinel no longer leaves requests waiting for the default proxy timeout.
- Raw client IP is used transiently for scoring/rate accounting and is not written to Sentinel's event. Each event carries an edge-generated, non-client-controlled request correlation ID, a deterministic non-secret fingerprint of the active policy settings, the policy-schema version, and `MIRAGE_BUILD_ID`. The edge and core use custom access logs that retain only the correlation ID, method, coarse path class, status, limiter/decision fields, and upstream status—not a raw URI, query string, or peer address. Sentinel HMAC-hash-chains every event (`seq`, `prev_hash`, `event_hash`) with `MIRAGE_HMAC_KEY` and preserves `request_id` plus the threshold-crossing fingerprint for reconstruction. Verify a retained copy with `sentinel verify-audit`. An altered, middle-removed, reordered, or non-canonical event fails verification. Trailing deletion fails only when `--expect-events` and `--expect-last-hash` are supplied from a separately retained head. Restart resumes the chain from a verified `MIRAGE_AUDIT_PATH` copy. A full audit queue still drops events so policy stays available; each drop is a case defect and reconstruction of that interval is incomplete. Default stdout and Docker log retention remain `local-not-evidentiary` until `MIRAGE_AUDIT_PATH` is set to a writable retained file. That local hash-chained file is still not WORM storage. A fingerprint is a correlator, not a person or a location. The default build label is `local-unversioned`; set it to an immutable source or image reference for any review candidate or release, but do not mistake a label for artifact provenance. The client fingerprint is HMAC-SHA256 truncated to 128 bits over IP and User-Agent, only created after threshold crossing. It remains correlatable while the key is unchanged; shared NAT users with the same User-Agent can share a fingerprint, while User-Agent changes alter it. Protect the HMAC key and rotate it deliberately (rotation changes pseudonyms).
- NGINX passes the actual peer address, replaces forwarded identity headers, and strips common URL/method override headers before forwarding. If deployed behind a load balancer, configure and restrict NGINX real-IP handling to trusted proxy CIDRs before deployment.
- Compose puts Sentinel, the protected origin, and Labyrinth on separate internal networks. The core spans those zones and requires the outer edge's ingress credential. Only the outer edge publishes a port. It retains a default route on its host-facing Docker bridge. Labyrinth has only the internal deception network and its own credential. The Docker daemon and host remain trusted. Before remote access, configure the trusted TLS edge, firewall, egress, secrets and logging.
- The local gateway accepts only `localhost` and `127.0.0.1` Host values; the public edge applies its rate policy before rejecting an unapproved Host with HTTP 421. It caps request bodies at 64 KiB, bounds client header/body/send times, and limits concurrent connections per peer and across the local edge. The no-deception safety decision is based on the core NGINX parser's method, `Content-Length`, and `Transfer-Encoding` view in this HTTP/1.1 local deployment; preserve or strengthen that rule at any TLS/HTTP/2/front-proxy boundary. Before using a real hostname or service, configure its Host allowlist and canonical upstream host, and calibrate body, timeout, concurrency and rate limits against service-owner traffic and objectives.

## Optional model intelligence

No provider, API key, or model is configured. `internal/intel` provides a bounded asynchronous fan-out interface for up to five adapters and returns advisory result values only. It is not imported by Sentinel or the routing path. An opt-in consumer may attach those annotations separately; results have no way to write Sentinel thresholds, scores, routing headers, or enforcement state.

## Replace the demo origin

Replace the `backend` service with the protected application and adjust its upstream name/port in `deploy/nginx/default.conf`. Preserve the dedicated protected-origin network and avoid exposing the backend directly. Add the service's approved hostname to both `mirage_edge_route` in `deploy/nginx/edge.conf` and `mirage_valid_host` in `deploy/nginx/default.conf` and set the canonical upstream Host deliberately. Review proxy headers, request size limits, timeouts, TLS termination, trusted proxy CIDRs, log retention, and incident response before production use.

## Validation

```sh
go test ./...
docker compose config --quiet
docker compose up --build -d
docker compose ps
# Optional when Gitleaks is installed; .env stays excluded by policy.
gitleaks detect --source . --no-git --redact --no-banner
```

For controlled local checks, run `./scripts/red-team-smoke.sh` for low-volume detection, routing, correlation, and privacy cases; `./scripts/continuity-smoke.sh` for the synthetic task journey, constrained Sentinel pressure, fail-closed/degraded outage responses and recovery; and `./scripts/rate-limit-smoke.sh` for NGINX aggregate/direct-peer dry-run and 429 enforcement, rotating-peer aggregate request control, aggregate connection pressure, Host-rejection rate coverage, and a paced benign journey under the low aggregate budget. Each script restores the prior `.env` content and Unix mode, recreates the local stack, and treats failed restoration or health verification as a test failure. HTTP probes stay on host loopback except for the red-team direct-access and the rate-rotation/connection checks, which use only bridge IPs and short-lived containers belonging to the current local Compose project. No suite contacts a public, third-party, government, or production target.

Lantern is a deterministic deception edge and behavioral scoring gateway designed to pair with application authentication, network-layer rate controls, and environment-specific deployment hardening.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. Read the license.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X. Lantern was previously published as MIRAGE. The owner is unchanged.

You may use this project free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE).

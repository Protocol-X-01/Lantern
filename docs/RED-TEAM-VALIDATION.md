# Local red-team verification

## Scope

Tests were run against the loopback-published MIRAGE demo at `127.0.0.1:8088`, with synthetic requests and no external targets. The direct-access regression additionally inspects only private bridge addresses whose containers carry the current Compose-project label, and the relay check runs inside the current Labyrinth container. The automated smoke script sends a small, fixed set of local requests, restores the original `.env` content and Unix mode, recreates the local stack, and fails if restoration or health verification fails. Enforcement is enabled only temporarily for the test; the default stack is restored to shadow mode afterward.

Run it from the project directory:

```sh
./scripts/red-team-smoke.sh
```

## Observed results

| Probe | Sentinel score | Result |
| --- | ---: | --- |
| Normal browser request to `/` | 0 | Allowed to protected demo origin (HTTP 200) |
| Client-supplied request ID plus a unique synthetic query marker | N/A | Edge replaced the supplied ID; one generated ID appeared in edge, core, and Sentinel records, while the supplied ID and query marker were absent from those retained logs |
| One `/wp-admin/` path probe | 35 | Below threshold; ordinary origin response (HTTP 404) |
| `sqlmap` User-Agent on `/` | 25 | Below threshold; protected origin response |
| Sensitive path in query `/?next=/.env` | 35 | Recorded below threshold; normal origin remains reachable |
| Double-encoded traversal `/%252e%252e` | 95 | Sensitive-path (+35) and encoded-traversal (+60) signals; diverted |
| Threshold-crossing `POST` traversal with a synthetic body | 95 | HTTP 403; deterministic policy denies instead of forwarding body to either origin or Labyrinth |
| Threshold-crossing `GET` traversal carrying a synthetic body | 95 | HTTP 403; the core's body metadata makes it ineligible for decoy routing |
| Four-layer encoded traversal `/%2525252e%2525252e` | 95 | Both path and traversal signals; diverted |
| 16-layer and 65-layer encoded traversal | 95 | Both diverted; input still encoded at the 64-layer work limit is treated as suspicious |
| 20-layer encoded sensitive path and query | 35 each | Both recorded after normalization; isolated signals remain below threshold |
| Client `X-Original-URL`, `X-Rewrite-URL`, and method-override headers on `/` | 0 | Gateway strips these headers before forwarding; demo root remains the route |
| Direct bridge-IP requests to backend, Sentinel `/auth` and `/metrics`, decoy, and the core gateway with attacker-controlled credentials | N/A | HTTP 403 for each |
| Client-supplied ingress credential sent through the public edge | N/A | HTTP 200 protected response; outer edge replaces the supplied value |
| Labyrinth request to core gateway with a valid Host but no ingress credential | N/A | HTTP 403; cannot relay to the protected origin |
| Unapproved Host value | N/A | HTTP 421 after the edge's server-level rate policy; the separate rate suite verifies a low-budget Host burst cannot avoid rate controls |
| 9 KiB request header | N/A | HTTP 400 at gateway |
| 65,537-byte request body | N/A | HTTP 413 at gateway (64 KiB limit) |
| Conflicting Content-Length and Transfer-Encoding | N/A | HTTP 400 at gateway |
| Threshold-crossing request in shadow mode | 60 | Effective decision `allow`, `would_decide=deceive`; backend response remains normal |
| Four requests above a temporary per-IP limit of three | 25 | Rate signal recorded; still below threshold alone |
| Sensitive path after that burst, with changing forged `X-Forwarded-For` values | 60 | Diverted; NGINX used its direct peer address rather than the forged forwarded values |
| Sentinel stopped during a request (initial prototype) | N/A | Initial behavior was HTTP 500; superseded by the explicit 503 outage posture described below |

Sentinel emitted reason-coded JSON telemetry and created fingerprints only on threshold-crossing events. Shadow telemetry now separates the effective routing decision from the would-enforce decision, verified by the local smoke test and unit test. Unit tests also exercise rate-table capacity, malformed settings, fingerprint privacy, and concurrent advisory fan-out.

## Threat-path coverage

| Attacker move | Preemptive control exercised | Remaining gap |
| --- | --- | --- |
| Probe likely admin/config paths or encode them repeatedly | 64-layer path/query inspection; still-encoded input is suspicious; shadow records would-divert action | Selected signatures only; app-specific routes and representative false-positive traffic remain untested |
| Supply alternate routing or client-identity headers | Common URL/method overrides are stripped; forwarded identity is replaced; unapproved Host is rejected | Real applications may define other trust headers; service hostname integration needs explicit configuration |
| Reach Sentinel, backend, decoy, metrics, or the core gateway around the public edge | Separate internal networks, gateway credential, and a distinct edge-to-core ingress credential; direct unauthorized bridge requests and Labyrinth-to-core relay return 403 | Host/Docker-daemon access is trusted and can inspect credentials |
| Exhaust request parsing or hold gateway resources | Header/body limits, request timeouts, per-peer 128-connection cap, fixed-key aggregate connection cap (768 by default), malformed CL/TE rejection | Distributed traffic, slow-client concurrency at scale and NGINX resource ceilings need service-specific capacity tests |
| Force policy service into overload or outage | No origin forwarding on Sentinel timeout; fail-closed/degraded modes return 503; accepted synthetic work recovers | Fail-closed reduces availability; no production service journey or owner-approved degraded flow exists |
| Coax the Labyrinth into receiving submitted or API data | Core supplies parsed method/body metadata; Sentinel denies enforced threshold crossings that are unsafe or body-bearing, and shadow records `would_decide=deny` | The local proof is HTTP/1.1 only; production TLS/HTTP/2/front-proxy behavior and application contract must preserve or strengthen this rule |
| Hide harmful content behind an ordinary URL | Gateway still applies transport/body bounds; application remains behind authenticated private origin | Sentinel does not inspect request bodies or most headers; application controls and a request-aware WAF are required |

## Fix found during testing

The first double-encoding probe exposed a parsing gap: Go may leave `URL.RawPath` empty when the canonical escaped representation is available through `EscapedPath()`. Sentinel now inspects escaped paths and queries through up to 64 decoding layers. Encoded sensitive paths score 35; encoded traversal adds 60, so traversal probes matching both score 95. Still-encoded input at the work limit is treated as suspicious. Tests cover 16, 64, 65 and 128 layers, plus ordinary percent-encoded spaces. The gateway also strips common URL and method override headers so an upstream application cannot silently route on a client-provided alternate path after Sentinel inspected the request URI.

## Limits and interpretation

This verifies the current scoring and routing behavior against a small local corpus. It does not establish protection against general web attacks, application-specific parser differences, distributed rate attacks, or attacks against a real application. A single low-confidence signal intentionally remains below the default threshold and reaches the origin; sensitive path plus scanner/missing User-Agent reaches 60, and rate pressure plus a sensitive path reaches 60. The default rate contribution plus only a missing/scanner User-Agent reaches 50 and remains allowed to reduce shared-NAT false diversion. A threshold-crossing unsafe or body-bearing request is denied only in enforcement mode; shadow retains it on the protected origin and records `would_decide=deny`. The local test covers NGINX's HTTP/1.1 method, `Content-Length`, and `Transfer-Encoding` interpretation, not HTTP/2 or a future front-proxy implementation. Representative browser, accessibility, mobile, API and shared-network traffic must be measured before any enforcement. Rate state is per process, capped at 8,192 client IPs, and the rate signal fails open for new clients when that table is saturated; tests verify other signals still score and expired entries can be pruned. MIRAGE deception is not an authentication or access-control boundary.

Sentinel outage modes are independently exercised by `scripts/continuity-smoke.sh`; see its results and limits in the continuity test report.

## Adversary-path review — 1 December 2026

Reviewed and exercised only against the local synthetic Compose deployment.

### Confirmed and mitigated in this revision

- **Query-only probes were invisible to Sentinel.** `/?next=/.env` scored 0 even though a path probe was present in the query. Sentinel now records `sensitive_query_probe` for 35 points. It remains below the 60-point diversion threshold by itself, so the request still reaches the normal origin. This preserves low false-positive behavior but is not a block rule.
- **Nested traversal and sensitive-path encoding exceeded earlier inspection depth.** Sentinel now checks up to 64 bounded decoding passes and treats still-encoded input at that limit as suspicious. The automated smoke test checks 16-layer and 65-layer traversals plus 20-layer sensitive path/query probes; unit tests check through 128 layers.
- **Peer-container lateral access was too broad.** Compose separates Sentinel, protected origin, and decoy onto individual internal networks. A later review still found that the multi-homed core gateway could be reached by the Labyrinth on the deception network and would relay to the protected origin. The revised topology adds a public outer edge and a dedicated `gateway_ingress` network; the core now rejects any request lacking the outer edge's separate ingress credential. The regression proves a Labyrinth-originated core request returns HTTP 403 while public traffic still reaches the protected demo.

### Remaining attacker paths and limits

- **Shadow mode intentionally forwards even threshold-crossing requests.** At-rest configuration is the canonical shadow pair, `MIRAGE_SHADOW=true` and `MIRAGE_ENFORCE=false`; this is observation-only. Do not read the current default as active protection. Diversion requires the canonical enforcement pair, `false/true`; startup rejects ambiguous pairs.
- **Single weak signals intentionally remain below threshold.** A sensitive query marker or a known sensitive path scores 35; an automation User-Agent scores 25. Either alone is allowed to the origin even in enforcement mode. Request bodies and most headers are not inspected by Sentinel, and this detector is not an access-control or WAF boundary. Application validation and an independent WAF remain necessary.
- **The fingerprint is a client correlation token, not a session identifier.** It is HMAC-SHA256 over peer IP and User-Agent, truncated to 128 bits, and remains stable for the life of the key. Unit tests cover input binding and key rotation. Shared NAT clients with matching User-Agent can correlate together; User-Agent changes split a client's history. Decide whether that privacy/utility tradeoff is acceptable before using the feature with real user traffic.
- **Application-specific override headers can create a second interpretation of a request.** The gateway now strips common URL-rewrite and method-override headers. Real applications may define other routing headers; review and strip those at the edge, and ensure the application does not trust client-supplied routing metadata.
- **General pass-through was a direct policy-evasion route during Sentinel overload.** The prior local stress test showed 512/512 synthetic submissions completed, including requests marked `sentinel_unavailable`. The policy and its NGINX configuration have been removed. The current continuity run verifies only fail-closed and static degraded responses; neither forwards a request to the origin when Sentinel fails.
- **The host can reach private bridge IPs, but cannot skip Sentinel, backend, decoy, or Sentinel metrics credential checks without the shared secret.** Direct host requests to all protected endpoints now return HTTP 403. The gateway injects the configured shared credential, and client-supplied headers cannot replace it. The decoy is synthetic and contains no secrets. A host user with access to the Docker daemon can inspect container environments and is therefore inside the trusted computing boundary; a same-UID user can also read the mode-0600 local `.env`. No remote route to bridge IPs was tested or established.
- **Host routing needs an allowlist.** The local gateway now accepts only `localhost` and `127.0.0.1`, rejecting other Host values with HTTP 421. A real deployment must configure its approved hostnames and canonical upstream Host before forwarding.
- **Request size and basic parser/resource boundaries are explicit in the local edge.** The gateway caps bodies at 64 KiB, client header buffers at four 8 KiB buffers, and peer concurrency at 128; it also bounds header/body/send times. Local probes confirmed oversized headers, oversized bodies and conflicting HTTP framing were rejected (400/413). These local values are demonstration defaults, not production capacity recommendations; slow-client concurrency and distributed load need separate service-specific benchmarks.
- **Reverse-proxy client identity is deployment-sensitive.** NGINX scores `$remote_addr` and overwrites forwarded headers. If another proxy is placed in front without carefully scoped real-client-IP configuration, rate state will be shared by that proxy address; trusting arbitrary `X-Forwarded-For` instead would enable spoofing. This topology was not exercised behind an external load balancer.
- **Normalization depth is bounded.** Path and query inspection is capped at 64 layers; still-encoded input at that limit is treated as suspicious. Alternate path grammars, app-specific query semantics, and parser differences at a real origin remain untested. The synthetic origin returns 404 for unknown paths and does not model filesystem or application vulnerabilities.

The HTTP attack traffic remains on `127.0.0.1`; the regression script additionally inspects the local Docker network and probes private container IPs, confirming direct calls without the gateway credential—including Sentinel metrics and the core gateway—return 403, an outer-edge request cannot preserve a forged ingress credential, and the Labyrinth cannot relay through the core. The local Docker engine requires the edge's non-internal bridge attachment for its loopback port publication, so this test does not establish egress confinement; production egress restrictions remain a deployment requirement. The latest constrained-pressure run under 0.01 CPU submitted 1,024 requests, accepted 994, and returned 30 explicit fail-closed responses; all accepted references were retrievable after recovery. That is bounded local failure-posture evidence, not production capacity or distributed-attack evidence. Stopped, paused/unresponsive, and degraded outage cases passed, with no general origin-forwarding mode available. Race tests, vet, Compose validation, both NGINX syntax checks, continuity smoke, rate-limit smoke, and local red-team smoke passed. No production origin or external target was contacted.

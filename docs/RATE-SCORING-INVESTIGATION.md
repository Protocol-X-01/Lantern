# Rate-scoring investigation

## Scope and current evidence

This is the first workstream in MIRAGE's continuing hardening goal. Work so far is limited to the local synthetic Compose deployment and deterministic unit tests. No real user traffic, production edge, or external target was used.

Sentinel keeps an in-memory exact counter per client IP for a configured time window. The table is capped at 8,192 entries. A client receives the configurable `MIRAGE_RATE_SCORE` contribution (default +25) only after exceeding the configured per-IP request limit. When a new client arrives at capacity, Sentinel checks the oldest expiry and reclaims at most 32 expired entries. It admits the client as soon as the first slot expires. If the table contains only active windows, unseen clients receive no rate points and the event records `rate_state_capacity_open`. Existing-client counters and independent path/query/User-Agent signals continue to work. Sentinel restart discards this state; multiple replicas would maintain separate counters.

The expiry queue has one entry per tracked peer. Resetting a peer's window
moves it to the back, so reclamation checks the oldest entry first without
scanning the table. Expired entries can remain allocated until a new client
arrives at capacity. The entry gauge measures allocated peer state, including
those entries. The queue replaces the prior once-per-window scan and advances
the policy schema to v2 because admission and scoring coverage can recover
sooner. Signal weights and the full-active-table posture remain unchanged.

Focused tests now demonstrate:

- A single request from each of 100,000 distinct synthetic IPv6 identities receives no per-client rate score; state remains capped at 8,192 and records every untracked identity as a capacity-open event.
- Repeated requests from one IP cross the configured threshold on request `limit + 1`; the score resets at the exact configured window boundary.
- At capacity, independent signals still score and both peer and expiry state remain bounded. A request just before the first expiry is untracked. A request at expiry is admitted and reclaims at most 32 entries, preserving any peer whose window was renewed.
- `MIRAGE_RATE_SCORE` defaults to 25, rejects out-of-range values, and must remain strictly below `MIRAGE_THRESHOLD`; rate pressure therefore cannot independently divert or deny. A rate-pressured shared peer with only a missing User-Agent scores 50 and remains allowed; a rate-pressured sensitive-path probe scores 60 and reaches the normal default threshold.
- The full Go race suite and `go vet` pass with these cases.

These are scorer-level tests. They do not model NGINX client identity behind real proxies, distributed production traffic, or legitimate users sharing NAT addresses.

On 15 December 2026, the saturated lookup microbenchmark on the local
i5-12450H reported 130 ns/op with one Go scheduler thread and 138 ns/op with
four, at one allocation per operation. It measures throughput of the
no-expiry scoring path in a fully occupied table. It does not measure
reclamation cost, lock wait time, or end-to-end request latency.

## Design separation

Rate scoring estimates one client's behavior and contributes to Sentinel's explainable risk score. Traffic limiting protects service resources. A single per-IP score should not be treated as distributed denial-of-service protection, nor should aggregate overload alone label every client as malicious.

Candidate bounded mechanisms:

| Mechanism | Benefit | Main cost or risk | Appropriate use |
| --- | --- | --- | --- |
| Exact per-IP map | Simple, interpretable counts | Fixed entry cap; unseen identities at capacity lose rate points; restart/replicas fragment state | Keep as a local low-volume behavioral signal |
| Fixed-size frequency sketch | Bounded memory; approximate frequency remains available under identity churn | Hash collisions overcount benign clients; still local unless coordinated; not a global volume limiter | Optional approximate risk signal after a collision/false-positive study |
| Shared overflow bucket | Very low memory; records pressure from new identities after map saturation | One source can poison the bucket and affect unrelated clients | Pressure telemetry only; never sole reason for deceptive diversion |
| NGINX request-rate limiter | Fast edge throttle; shared among workers on one gateway instance; can cap aggregate pressure separately from per-IP pressure | Thresholds can reject legitimate bursts; state is not automatically shared across gateway replicas | Implemented in dry-run for the local Compose gateway; enforcement remains a calibrated operator action |
| External shared store or managed edge control | Can coordinate across replicas and source regions | New latency, availability, security and operations dependencies; explicit store-failure posture required | Later multi-replica/production stage with an owner and SLO |

## Initial recommendation

1. Keep Sentinel's per-IP score bounded and observable. Preserve `rate_state_capacity_open`; expose aggregate metrics for capacity events, prunes, active entries, and rate-trigger outcomes without logging raw IPs.
2. Treat capacity exhaustion as reduced *rate coverage*, not evidence that each unseen source is malicious. Keep this signal out of enforcement on its own; Sentinel rejects a rate score that could reach the configured threshold alone.
3. Run the independent NGINX aggregate request ceiling and per-peer request control in dry-run first. Use an explicit 429 response, separate from Labyrinth routing. Calibrate against the synthetic journey and state clearly that a per-instance limit multiplies across replicas.
4. Defer a shared external counter until there is a real multi-replica requirement and an operator for its latency, outage, security, and recovery behavior.
5. Keep rate-based diversion disabled for real services until client-IP trust, shared-NAT effects, benign replay false-positive rates, essential-journey impact, and rollback have service-owner approval.

This recommendation is provisional. The exact rate budgets and overload response need measurements and service-owner objectives; generic values would be guesses.

The default +25 rate contribution is intentionally below the level that, with only the +25 missing/scanner User-Agent signal, would divert a potentially benign client behind a shared peer address. A sensitive-path signal (+35) plus rate pressure still reaches the default threshold of 60. Aggregate NGINX throttling remains independent of this scoring tradeoff.

## Local edge rate control

The public Compose `edge` service now has two [NGINX `limit_req`](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) zones plus two connection ceilings:

- `mirage_global`, keyed by the NGINX virtual-server name, protects the single local edge from aggregate traffic even when direct peer identities rotate.
- `mirage_client`, keyed by `$binary_remote_addr`, bounds one direct peer independently.
- `per_client`, keyed by `$binary_remote_addr`, caps one peer at 128 concurrent connections.
- `mirage_global_conn`, keyed by a fixed edge value, caps the entire local edge at `MIRAGE_EDGE_GLOBAL_CONN_LIMIT` (768 by default).

The request-rate zones live in `deploy/nginx/rate-limits.conf.template`; rate and aggregate-connection policy directives live in `deploy/nginx/rate-policy.conf.template` and are rendered by the outer-edge NGINX entrypoint. This keeps environment values out of the static `nginx.conf` file. Before rendering, the entrypoint accepts only `on` or `off` for the dry-run setting, 1–100,000 canonical requests-per-second values, 1–1,000,000 canonical burst values, and a 1–1,024 canonical aggregate connection ceiling. It refuses malformed, non-canonical, out-of-range, or directive-like values without echoing them. The policy attaches at the outer-edge server level before Host routing, so an invalid Host cannot become an unbounded cheap-response path. The core gateway is a separate NGINX service, so its Sentinel authentication subrequest is not counted as customer traffic by the outer edge.

`MIRAGE_EDGE_RATE_DRY_RUN=on` is the safe default for the two request-rate zones. NGINX records `REJECTED_DRY_RUN` in the public edge access log while forwarding those requests normally. Setting it to `off` activates request-rate enforcement: excessive traffic receives HTTP 429, `Retry-After: 1`, and `X-Mirage-Edge-Limit: rate`. The per-peer and fixed-key aggregate connection guards are intentionally always on even when request-rate controls are dry-run. Their overflow response uses `X-Mirage-Edge-Limit: connection` and deliberately omits `Retry-After`, because a slow client can hold a connection for an unknown duration. `limit_conn` starts counting only after a request header is completely read; the separate 10-second header/body deadlines remain necessary. The access log records both `limit_req` and `limit_conn` statuses, although it does not identify which request-rate zone fired. Neither 429 is an intelligence or deception decision, and neither sends a request to the Labyrinth.

`scripts/rate-limit-smoke.sh` first proves that malformed and out-of-range rendered settings are rejected at startup. It then uses deliberately small, isolated budgets (3 requests/second, burst 1). It keeps the per-peer budget high to exercise the aggregate zone, then keeps the aggregate budget high to exercise the direct-peer zone. A separate aggregate phase starts two short-lived, restricted containers on the private edge network so NGINX observes two different peer IPs; both send traffic concurrently while the direct-peer budget remains high. A second two-peer phase holds incomplete-body connections at a temporary aggregate connection ceiling of eight, proves a ninth request receives the connection-cap 429 without `Retry-After`, then proves recovery after holders close. The script also confirms a low-rate invalid-Host burst yields both rate 429s and the expected 421 after recovery. It requires 20 logged requests, at least two identities, and both 200 and edge-generated 429 responses for rate phases. After each bucket drains, it runs a deliberately paced synthetic submit-and-check journey at the low aggregate setting, making the availability tradeoff observable rather than assuming all legitimate traffic should be rejected. It verifies dry-run logging, enforced response contracts, and recovery, then restores the prior `.env` content and Unix mode, recreates the stack, and verifies health. The script is restricted to the local Compose demo; the temporary client containers have no host ports and are removed even if the suite is interrupted.

Live execution on 15 December 2026 passed after a clean local Docker rebuild:

| Phase | Isolated limit | Result |
| --- | --- | --- |
| Aggregate dry-run | 3 r/s, burst 1; peer limit 1000 r/s | 20/20 synthetic requests forwarded as HTTP 200; gateway recorded `REJECTED_DRY_RUN` |
| Per-peer connection-cap guard, request-rate dry-run and enforcement | 128 held incomplete-body requests per peer; request-rate zones at 100,000 r/s | Passed in both request-rate modes: the 129th and a concurrent retry received `X-Mirage-Edge-Limit: connection` HTTP 429 with no `Retry-After`; the access log recorded `limit_conn=REJECTED`, and a normal request recovered after holders closed |
| Aggregate connection-cap guard across rotating peers | Temporary global cap 8; two Compose peers each held five incomplete-body requests | While eight holders were active, a ninth request received `X-Mirage-Edge-Limit: connection` HTTP 429 with no `Retry-After`; it recovered after holders closed |
| Aggregate enforcement | 3 r/s, burst 1; peer limit 1000 r/s | 2 allowed and 18 HTTP 429 responses, each with `Retry-After: 1` and `X-Mirage-Edge-Limit: rate`; recovery request returned HTTP 200 |
| Aggregate enforcement with two rotating internal peers | 3 r/s, burst 1; peer limit 1000 r/s | 2 distinct peers sent 20 requests; 2 forwarded and 18 edge-generated HTTP 429 responses |
| Paced benign synthetic journey at aggregate enforcement setting | 3 r/s, burst 1; peer limit 1000 r/s | Passed: landing, submit, and reference lookup completed when deliberately spaced 0.5 seconds apart |
| Direct-peer enforcement | 3 r/s, burst 1; aggregate limit 1000 r/s | 2 allowed and 18 HTTP 429 responses; recovery request returned HTTP 200 |
| Invalid Host under aggregate enforcement | 3 r/s, burst 1; unsupported Host | 2 HTTP 421 responses and 18 `X-Mirage-Edge-Limit: rate` HTTP 429 responses; after recovery the same Host returned HTTP 421 |

This proves the local single-instance paths, not an appropriate production budget or multi-gateway coordination.

Sentinel's authenticated internal `/metrics` endpoint reports `mirage_sentinel_rate_entries`, `mirage_sentinel_rate_capacity_open_total`, `mirage_sentinel_rate_pruned_entries_total`, `mirage_sentinel_rate_threshold_total`, `mirage_sentinel_telemetry_write_failures_total`, and `mirage_sentinel_policy_info`. The policy-info label includes a deliberate schema version alongside the non-secret build and policy identities. It deliberately exposes aggregate counters only: no raw client addresses, pseudonymous fingerprints, request paths, or user-agent values appear in the metrics output. Tests cover the gateway credential requirement, telemetry write-failure accounting, and this privacy property.

The rebuilt stack returned all four metric series through the core gateway's internal Sentinel-control path. The red-team regression also confirmed that a direct bridge-IP request to `/metrics` with an attacker-controlled credential receives HTTP 403.

The local rate zones are shared by workers of one NGINX edge. The core gateway resolves the Sentinel service into an upstream pool. One edge budget applies before requests reach that pool, even when two Sentinel processes serve decisions. The isolated candidate replay checks membership, per-replica policy counters, and the rejection audit. Sentinel's per-client rate state remains local to each process. Multiple NGINX edges would need coordinated budgets. A production design also needs the service's trusted proxy model, bounded zone capacity, and an approved false-positive and availability budget.

### Bounded local load calibration

The [candidate writes profile](PUBLICATION.md#local-image-inventory) recreates
only the disposable edge with an enforced 12 requests/second aggregate budget
and burst four. Each four-second nominal phase alternates protected page reads,
synthetic submissions, and authenticated receipt lookups. Scheduled rates are
6, 12, 24, then 6 requests/second. Each phase must reach 98% of its scheduled
rate. The evidence retains request ID, response status, latency, edge
disposition, and which Sentinel handled each admitted request. Both Sentinel
replicas must serve each phase. The over-budget phase must shed requests at the edge,
and the lower phases must complete without throttling. Every accepted
submission's receipt is verified afterward.

The evidence reports offered rate, per-route dispositions, empirical admitted
response percentiles, and one Docker CPU and memory snapshot inside each phase.
Docker CPU percentages use its host-CPU convention. Memory percentages use
each container's configured limit. These are snapshots from short, same-host
measurements with one source and two Sentinel processes in shadow. Production
capacity, sustained resource pressure, and multi-edge coordination require
different evidence.

The runner also repeats below-budget, overload, and recovery with two benign
read clients on a disposable internal Docker bridge attached to the same
edge. The low-rate phases schedule three requests/second from each client.
The overload phase schedules 11 and 13 requests/second so the two sources
offer about twice the same aggregate budget. Each phase is nominally eight
seconds. Client-side socket addresses must match the two private Docker
addresses, and audited rejections must occur before either Sentinel. The
summary reports admissions for each client. The fixed local waveform leaves
fairness across real clients and coordination across separate edges open.
Pass `peers` as the third argument to the isolated candidate runner to
reproduce this phase directly.

## Shared-address journey calibration

Run the deterministic Sentinel replay with:

```sh
go test -v ./internal/sentinel -run '^TestSharedPeerJourneyCalibration$' -count=1
```

The replay interleaves 16 synthetic users through a landing page, a form submit, and a status lookup, with half the users missing a User-Agent. Each case feeds 48 observations through the Sentinel auth handler over 4.8 seconds of simulated time. Defaults are a threshold of 60 and a budget of 30 requests per peer per 10 seconds. The raised-score comparison changes only the rate contribution, from 25 to 35.

| Case | Rate signals by step (landing / submit / lookup) | Would deny | Would divert |
| --- | --- | ---: | ---: |
| Separate peer addresses, default rate score | 0 / 0 / 0 | 0 | 0 |
| One shared peer address, default rate score | 0 / 2 / 16 | 0 | 0 |
| One shared peer address, rate score 35 | 0 / 2 / 16 | 1 submit | 8 lookups |

All auth requests returned allow in shadow mode. At the shared peer's window boundary, a new submit with no User-Agent returned to score 25 and would allow. Raising the rate contribution to 35 makes a missing User-Agent sufficient to cross the default threshold under shared-address pressure. Keep the default contribution for the demo and measure would-deny and would-divert separately by legitimate journey before tuning a real service. This fixture exercises Sentinel policy in isolation.

The live Compose replay measures both layers:

```sh
./scripts/rate-limit-smoke.sh --journeys
```

Eight loopback users attempt the landing, submit, and lookup steps through one shared peer. Each user proceeds only when the previous step succeeds, with a 1.2-second pause between groups of requests and no retries. The test uses a temporary aggregate budget of 3 requests per second with burst 2 and a Sentinel trigger above 2 requests per 10 seconds. Sentinel stays in shadow mode with the default +25 contribution and threshold of 60. Each response ID must join to one edge access record, and the set of Sentinel audit records must match exactly the requests forwarded by the edge. Counts are reported per step. The test reuses the smoke suite's configuration snapshot and restoration.

Run without concurrent demo traffic. The test also requires the change in
Sentinel's aggregate decision counters to match the correlated request count
exactly, so unrelated requests during the sample invalidate the result.

Observed on 15 December 2026:

| Edge mode | Attempted landing / submit / lookup | Edge 429s | Edge dry-run rejects | Sentinel rate signals | Completed journeys |
| --- | --- | ---: | ---: | ---: | ---: |
| Dry-run | 8 / 8 / 8 | 0 | 15 | 22 | 8 / 8 |
| Enforce | 8 / 3 / 3 | 5 | 0 | 7 | 3 / 8 |

All five 429s came from the landing step and had no corresponding Sentinel event. Sentinel would allow every observation in both runs. Edge enforcement changes which requests Sentinel sees, so Sentinel shadow counts alone would miss these five blocked journeys. The counts depend on local timing and the deliberately small test budgets. Representative service traffic and owner-approved budgets remain necessary for deployment.

A rerun with aggregate policy metrics matched 24 Sentinel evaluations in edge
dry-run and nine with the edge limit enforced. Both matched the correlated
audit events exactly, with zero would-deny and zero would-divert decisions.

## Measuring shadow decisions

The authenticated Sentinel endpoint exposes
`mirage_sentinel_policy_decisions_total` with fixed `mode`, `decision`, and
`would_decide` labels. It emits three series per process, including zero
counts before traffic. In shadow mode each effective decision is `allow` and
the three would-enforce outcomes are `allow`, `deceive`, and `deny`.
The counter increments when Sentinel evaluates policy, independently of whether
the audit write succeeds. It excludes unauthenticated policy requests and
traffic rejected before reaching Sentinel.

Use counter increases over a specified observation window and handle resets on
process restart. Divide the increases for would-divert and would-deny
separately by all evaluated requests for that same process, window, and policy.
Record the build and policy IDs and the sample size. Keep edge 429s and gateway
503s alongside the decision ratios. Evaluate legitimate journey outcomes
separately before setting an enforcement threshold. The aggregate counter
cannot establish user intent, determine a false-positive rate by itself, or
confirm that a proxy or application completed the selected action.

Audit delivery uses one background writer and a queue of 256 waiting events.
When it is full, Sentinel drops new events and increments
`mirage_sentinel_telemetry_dropped_total`. Sink write failures have their own
counter, `mirage_sentinel_telemetry_write_failures_total`. The policy counters
still reflect each evaluated request. After HTTP shutdown, Sentinel drains the
queue within the remainder of a shared five-second shutdown budget. A stalled
writer can leave queued events undelivered at process exit.

Any increase in either audit loss counter means the per-request audit sample is
incomplete. Record the window and policy ID, check the sink and collector, and
repeat the calibration once delivery is healthy. Counters reset on process
restart. Retain separate evidence of collector downtime and forced termination.

## Acceptance tests for the next stage

- Rotate at least 100,000 synthetic valid source identities and verify bounded state, explicit pressure accounting, and no silent loss of all aggregate-rate signal. **Completed in Sentinel's deterministic unit test; the separate two-peer edge-limiter regression passed on 14 December 2026.**
- Test just-before/after window and pruning boundaries with an injectable clock; report prune time and lock contention. **Boundary behavior is covered by a deterministic unit test. A saturated lookup microbenchmark measures the scoring path with a shared table. End-to-end capacity measurement remains open.**
- Interleave synthetic clients behind one shared address and report rate triggers and shadow `would_decide` counts by journey. **Covered in the Sentinel fixture and local correlated Compose replay. Representative service traffic remains open.**
- Interleave a small high-rate source set, identity rotation, and benign shared-address and new-peer journeys at capacity. `TestMixedSyntheticRatePressurePreservesBenignJourneys` exercises the authenticated Sentinel handler and the synthetic application handler in one process. In each of shadow and enforcement modes, it completes 200 landing/submit/receipt journeys while sending 100,000 additional one-request identities at capacity. It checks the established rate signal and missing User-Agent signal, explicit tracking loss for new peers, a peak of 8,192 entries, zero benign diversions or denials, and bounded recovery at expiry. A combined run through a deployed edge and representative network topology remains open.
- Measure p50/p95/p99 latency, CPU and memory under 1x and 2x proposed traffic budgets, bursts, state saturation, Sentinel restart and gateway replica skew.
- If using an aggregate limiter, verify its 429 behavior, non-forwarding property, recovery, and explicit failure posture. Confirm no limiter failure creates an origin-forwarding route.
- Do not enable real-service enforcement until the service owner sets the false-diversion budget and accepts availability, identity, privacy, proxy, and operational assumptions.

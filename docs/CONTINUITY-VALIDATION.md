# Sentinel outage and recovery validation

Validated against the local synthetic Compose deployment using `./scripts/continuity-smoke.sh`. The script first verifies that a directive-like outage-policy value is refused at gateway startup, then snapshots the existing `.env`, temporarily exercises each posture, restores its content and original Unix mode, recreates the five-service stack, and verifies recovery. A restoration or health-check failure makes the script fail.

The script checks the synthetic service journey end to end: load `/journey`, submit a `payment-status` request, and retrieve its generated reference. It sends a 256-request/16-worker landing-page burst, then limits Sentinel to 0.01 CPU and submits up to 2,048 requests in 512-request batches (64 workers). It records whether any auth decision times out rather than assuming constrained CPU must induce saturation. Successful requests receive HTTP 202; a request that does time out at Sentinel receives the configured 503 and is never forwarded. Accepted references are checked after Sentinel restarts at its normal 0.5 CPU limit. Separate stopped and paused-Sentinel cases deterministically exercise the non-forwarding 503 contract. This is a bounded synthetic exercise, not a production capacity or DDoS benchmark.

## Health-check resource headroom

During later local configuration work, the Sentinel container's former 16-process limit was observed to leave only three process/thread slots while the Go service itself used 13. Its separate Go health-check process then failed while creating runtime threads, leaving the service marked unhealthy. Compose now sets `GOMAXPROCS=2` and a bounded 64-process limit for Sentinel. A fresh local rebuild of the revised five-service topology on 14 December 2026 confirmed Sentinel healthy with 8 PIDs under the 64-PID ceiling; both NGINX configurations, the protected loopback route, and authenticated internal metrics also passed. This is resource-headroom evidence for the local image, not a production sizing result.

| Configured outage policy | Sentinel unavailable result | Validation |
| --- | --- | --- |
| `fail_closed` (default) | HTTP 503, `Retry-After: 30`, `X-Mirage-Outage-Policy: fail_closed`; no origin response | Passed |
| `degraded` | HTTP 503 static support message, `Retry-After: 60`, marked `degraded` | Passed |

After the pressure run, Sentinel was recreated at its Compose CPU limit and every accepted synthetic request reference remained retrievable. With Sentinel stopped, the fail-closed root request returned its documented 503. With Sentinel paused and unresponsive, the task submission returned a marked fail-closed 503 in about 2.0 seconds; after unpausing, health recovered. The degraded task submission returned its support-page 503. The continuity HTTP test uses host loopback and synthetic data; the Compose deployment restores shadow threat policy and the previous outage policy. Separate red-team/rate tests also use only Compose-owned local bridge networks for isolation and source-rotation checks; no suite contacts a public or third-party target.

On 14 December 2026, the driver submitted 1,024 requests before it observed the first fail-closed batch. It recorded 994 accepted, 30 fail-closed 503s, 1.600 s p95, and 11.902 s wall time. All 994 accepted references remained retrievable after Sentinel recovery.

On 15 December 2026, after adding application receipt credentials, all 2,048
constrained submissions were accepted and retrieved after Sentinel restarted.
The run recorded 0.991 s p95 and no auth timeout. The separate 256-request landing
burst recorded 0.039 s p95. The journey check confirmed a valid receipt permits
lookup and a reference without its receipt returns 404. The synthetic receipt
credentials used for recovery stay in the driver's private temporary file until
cleanup. The stopped and paused Sentinel cases provide separate 503 and
non-forwarding evidence. Latency and pressure outcomes depend on host scheduling.

The 15 December rerun after splitting the core proxy routes again accepted and
recovered all 2,048 receipt-bearing submissions. It measured 0.898 s p95 for
the constrained submissions and 0.009 s p95 for the 256-request landing burst.
No auth timeout was observed during the pressure phase.

A separate Sentinel-only rollback rehearsal issued a receipt before switching
from shadow to enforcement, then restored shadow. The same receipt remained
usable in both modes, and the backend, edge, core gateway, and Labyrinth
container IDs all remained unchanged. On 15 December 2026 a loopback observer
recorded 67 protected responses, two marked fail-closed 503s, zero transport
failures, and zero unexpected responses over the full two-restart cycle. The
longest unavailable streak was one sample, and the largest gap between
successful sample starts was 1.405 seconds. This timing depends on the host and
probe cadence. It does not establish exact interruption duration, continuous
availability, or a production recovery objective.
[Reproduction command](READINESS.md#verify-the-restored-local-posture)

## Two-Sentinel pool loss and recovery

The isolated candidate runner also accepts a `continuity` profile for
exact-image regression coverage of the private access and outage contracts.
It checks direct origin and Sentinel metrics requests without the required
credential, and an ordinary core request from the Labyrinth network. It
pauses Sentinel under fail-closed mode, then stops it under degraded mode.
Both a landing request and a synthetic submission must return the marked
503 with the configured retry header and response body. Their request IDs
must match gateway records without a content-upstream status. The runner
restores fail-closed mode and confirms the original receipt is still valid.

The [isolated candidate runner](PUBLICATION.md#local-image-inventory)
exercises the configured fail-closed response with two Sentinel containers
behind one gateway. It checks steady protected responses after stopping one
replica, marked 503s after stopping both, and recovery after starting the same
two containers. The partial-outage and recovery samples each span the gateway's
configured 10-second DNS validity window. The runner verifies the original
receipt, compares container IDs and the gateway's start timestamp, and checks
that both replicas again evaluate requests. The integration log records ordered
response outcomes and time to the first protected response from the start of
each post-command sample window. These samples measure one local topology with deliberate
container stops and starts.

The runner also performs a rolling replacement in the same disposable stack.
It starts a third Sentinel while both original addresses are still allocated,
and verifies all three private addresses, images, and policy identities. For
planned retirement, it temporarily configures the core gateway to select only
the two verified peers that will remain. It syntax-checks and reloads the
gateway, waits for the previous workers to exit, and verifies a protected
response through each approved Sentinel before stopping the retiring replica.
It then matches Docker DNS to the intended pair and
reloads the normal DNS-resolved upstream configuration.

The observer starts one bounded pair of concurrent loopback requests per
second. The default `reads` profile loads the protected landing page and
looks up an existing receipt. The `writes` profile submits a synthetic
request alongside each authenticated receipt lookup. It verifies a distinct,
retrievable receipt for every observed HTTP 202 after restoring DNS.
The [candidate runner](PUBLICATION.md#local-image-inventory) accepts the
profile as its optional third argument. The
temporary aggregate budget is three requests per second with burst two. It
correlates both responses from each pair with the gateway log and requires
overlapping requests in all four windows: scale-up, drain, retirement, and
discovery restoration. Only audit IDs, path classes, outcomes, and timings
appear in the observations. Write receipts stay in a private temporary file
that the runner removes before checksumming the evidence. The
retirement window includes a one-second observation interval between stopping
and removing the old replica.
The final replay requires both recorded Sentinel containers to serve requests
through the same enforced edge budget. The runner verifies the receipt and
compares edge and core gateway start timestamps through the final replay.
The observation cadence can miss interruptions between samples. The longest
sampled success gap is measured within each request path. This
procedure requires administrative access to the disposable Compose project.

### Recovering a receipt after a dropped response body

The synthetic submission API accepts an optional secret `Idempotency-Key`
header. Generate 32 random bytes, encode them as 64 lowercase hexadecimal
characters, and keep the value private like the receipt token. A repeated
submission with that key and the same normalized request type returns the
original reference and receipt. Reusing the key for another request type
returns HTTP 409. Existing clients can still submit without the header.
A successful keyed submission returns `Idempotency-Replayed: false` for
creation and `Idempotency-Replayed: true` when replaying a retained receipt.

The writes rehearsal discards the first response body after receiving HTTP
202, drains and replaces a Sentinel, then explicitly sends the same request
through the gateway. It checks that the backend marked the recovered receipt
as a replay, confirms a further retry gives the same receipt, and checks that a conflicting payload returns
409. Each submission gets its own gateway audit ID. The retry state is
removed before the evidence package is checksummed.

Retry records share the synthetic app's in-memory 4,096-entry request bound.
Eviction or a backend restart ends the retention window. A real deployment
needs authenticated principal binding and durable atomic idempotency on the
protected application's write path. Neither this option nor the rehearsal
enables automatic gateway retry.

The core gateway gives each Sentinel TCP connection attempt 250 milliseconds
on the private same-host bridge. The request still fails closed if its selected
peer fails, and the gateway does not retry policy evaluation on a second
replica. The two-second send and read timeouts govern an established auth
connection. The transition evidence records each completed response's latency
and the largest gap between successful sample starts. Calibrate the connection
timeout against measured connect latency before adopting a remote control network.

## Important limits

- `degraded` is a static placeholder, not an operational read-only copy of a real public service. Replace it with a service-owner-approved alternative user journey.
- General origin pass-through during Sentinel failure has been removed. The only outage choices are `fail_closed` (503, no origin forwarding) and `degraded` (static 503 support response).
- The setting applies to this one demo gateway. There is no multi-service outage-policy engine, automatic health-based switching, central operator control plane, or test of a real upstream.
- Changing the selected policy requires recreating the gateway. The mode is an explicit deployment decision, not runtime autonomous adaptation.

## Local rollout and rollback

1. Start from `.env.example`, set unique `MIRAGE_HMAC_KEY`, `MIRAGE_GATEWAY_TOKEN`, `MIRAGE_INGRESS_TOKEN`, and `MIRAGE_LABYRINTH_TOKEN` values, keep `MIRAGE_SHADOW=true` and `MIRAGE_ENFORCE=false`, and select `MIRAGE_OUTAGE_POLICY=fail_closed` unless the service owner has approved another posture.
2. Run `docker compose config --quiet`, `docker compose up -d --build`, and `docker compose ps`. Confirm Sentinel is healthy and the protected demo journey returns HTTP 200.
3. Run `./scripts/continuity-smoke.sh`. It snapshots `.env`, simulates each posture and Sentinel restart, restores its content and Unix mode, then recreates and checks every local service on exit. Review telemetry and the validation report before any policy change.
4. To change the outage posture locally, edit `MIRAGE_OUTAGE_POLICY` in `.env` to `fail_closed` or `degraded`, then run `docker compose up -d --force-recreate gateway edge`. This is an operator action; it is not changed automatically by Sentinel health.
5. Roll back by restoring the previous `.env` policy and running `docker compose up -d --force-recreate gateway edge`. If either NGINX configuration is unhealthy, restore the last known-good config and recreate both; if needed, `docker compose down` stops the local demo.

## Acceptance criteria for the local MVP

- At rest: Compose is healthy, `/` returns HTTP 200, `MIRAGE_SHADOW=true`, `MIRAGE_ENFORCE=false`, and outage posture is `fail_closed`.
- With Sentinel stopped: the selected posture produces its documented status, body and headers; fail-closed does not return origin content.
- After Sentinel restart: health returns, `/` serves the protected demo page, and previously accepted synthetic request references can be retrieved.
- The landing-page burst meets its local p95 check; the 0.01 CPU pressure run records any timed-out auth decision without assuming one will occur, accepted references remain queryable after recovery, and the stopped/paused tests prove every timed-out request receives the selected non-forwarding 503 response.
- `.env` retains its pre-test content and Unix mode after the smoke script exits.
- Before a real service pilot: replace the synthetic task flow with owner-defined essential journeys, expand saturation and dependency-failure tests, review false positives and telemetry/privacy, and obtain service-owner approval for the per-service degraded/outage posture. Fail-closed intentionally makes the task unavailable when Sentinel cannot answer. General origin forwarding on Sentinel failure is disabled because it creates a direct policy evasion path. No production-origin acceptance is claimed here.

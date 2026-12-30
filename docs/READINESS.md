# Lantern readiness evidence

Current scope is a synthetic, loopback-only Docker Compose deployment. Treat
each row as a separate acceptance decision. A local pass supports review of the
demo. Moving to a real-service pilot requires separately recorded evidence and
sign-off from the service owner and an independent assessor.

| Control | Evidence available locally | Real-service acceptance |
| --- | --- | --- |
| NGINX admission and aggregate rate | [Rate and connection checks](RATE-SCORING-INVESTIGATION.md) cover invalid Host handling, per-peer and aggregate ceilings, distinct 429 responses, a two-peer aggregate exercise, and recovery. | Validate the approved TLS and trusted-proxy topology, upstream limits and network isolation. Demonstrate shared budgets under replica and dependency failures. |
| Bounded Go rate state and false positives | The combined in-process fixture interleaves 200 benign journeys and 100,000 rotating synthetic peers in each mode, keeps Sentinel bounded at 8,192 entries, and verifies expiry recovery. The separate Compose shared-address replay reconciles edge 429s, Sentinel events and counters. | Replay service-owner-approved traffic including shared networks and essential journeys. Agree maximum diversion, denial, rejection, and latency by journey. New identities lose Sentinel rate points during local table saturation. |
| Deterministic policy and application identity | Go selects policy outcomes. The synthetic origin authenticates possession of a per-record receipt independently. The model interface stays advisory. | Use the service's account authentication, authorization and session lifecycle. Verify access and identity boundaries separately from deception. |
| Labyrinth containment | The loopback evidence covers separate credentials, isolated networks and refusal to divert unsafe or body-bearing requests. The rollback rehearsal checks a fixed-target diversion with synthetic client headers and a query marker, and correlates its decoy access record. | Verify protocol and proxy behavior, least-privilege service identities, isolation from real data, and decoy egress constraints in the intended topology. |
| Telemetry and audit loss | The shared replay correlates request IDs and reconciles policy counters. The blocked-writer Go fixture verifies bounded audit delivery, drop reporting and continued policy decisions. HMAC hash-chain tests verify intact events and fail when an event is altered. Trailing deletion is detected only against a separately retained head. Queue drops are recorded as case defects. Default local retention stays marked `local-not-evidentiary`. | Retain a verified hash-chained copy plus its event count and last hash, then add WORM or equivalent immutable storage, collector delivery, access control, and loss recovery. A verified local chain is not production evidence storage. |
| Outage and rollback | [Continuity validation](CONTINUITY-VALIDATION.md) covers stopped and paused Sentinel, fail-closed and degraded responses, and recovery of accepted synthetic references. Pressure-induced timeouts are recorded only when seen. | Approve a degraded journey and rehearse rollback under representative traffic, failures and restart conditions. Confirm availability targets and accepted-work recovery. |
| Reproducibility and review | [Publication guidance](PUBLICATION.md) documents CI proof records by suite, local image inventories and candidate review fields. The local evidence has source snapshot hashes. Record the GitHub review commit and hosted run with the release evidence. | Retain the exact reviewed source, test results, published image digest, SBOM and signed provenance. Record independent findings and dispositions. A real-service deployment also requires authorization for that service and topology. |

## Verify the restored local posture

Run from the Lantern repository while the Compose demo is up and no smoke suite
is changing policy:

```sh
bash scripts/verify-local-posture.sh
```

This checks the running containers, the single loopback binding, Sentinel's
health and shadow metrics, the rendered fail-closed and rate dry-run settings,
the protected response, the public metrics route, and the Labyrinth boundary.
It checks Labyrinth's network membership and route metadata without sending
external traffic. It also confirms that the dedicated credential works and that
the protected-side credential receives HTTP 403 from Labyrinth. The script uses the
gateway-held credential inside the gateway for the internal scrape. The check
does not print the credential, read container logs, or modify policy. CI runs
it after restoration and retains the result with the other proof records.

For local rollback from an experimental policy, restore the previously approved
settings and recreate the affected services. A Sentinel change requires
recreating Sentinel, while edge rate and core outage changes require recreating
the corresponding NGINX service. Leave the backend running when rehearsing a
policy-only rollback so the in-memory demo receipts remain available. Run the
posture verifier when restoring the default shadow, dry-run, and fail-closed
posture. Rehearse a Sentinel-only policy change and rollback with:

```sh
bash scripts/policy-rollback-smoke.sh
```

The rehearsal issues one synthetic receipt before changing policy. It verifies
that the same receipt works with enforcement active and after shadow is
restored, with all four other container IDs unchanged. The rehearsal assumes an
isolated demo. A loopback observer makes one request at a time, pausing 200 ms
between requests, from before the first restart until restored posture and
receipt are verified. The summary distinguishes protected responses, marked
fail-closed 503s, transport failures, and unexpected responses. Its longest
gap between successful sample starts is an observed gap at this cadence.
Interruptions between probes may be missed. CI retains the outcome summary.
The recovery snapshot records the narrower Sentinel-only scope so an interrupted
rehearsal can restore shadow without recreating the demo origin. A real-service
rollback still needs availability and accepted-work checks across its own
dependencies.

If an interrupted smoke suite leaves a pending snapshot, the next smoke run
restores the saved policy and verifies stack recovery before it can stage
another configuration. If recovery fails, the snapshot stays private in
`.mirage-smoke-state/` for the retry. Resolve the reported Docker or service
failure before trying again. The saved policy may contain credentials.

## Review basis

A separate read-only agent review confirmed the limits of the recorded
shared-peer, receipt, and audit-backpressure evidence and identified that
smoke cleanup could clear its recovery snapshot after a failed stack restore.
The recovery guard now retains that state until runtime verification succeeds.
A later read-only agent review checked the mixed-pressure fixture and the
follow-up continuity records, including the four response-to-audit joins. See
the [reviewer brief](REVIEWER-BRIEF.md) for those results. Human review of the
GitHub candidate and any production assessment remain open.

## Capture a local review package

With the restored demo running, run:

```sh
bash scripts/capture-local-review.sh
```

The command prints a private directory containing a source snapshot, its
`SOURCE-SHA256SUMS`, fresh static and runtime posture results, and SPDX
inventories of the currently running images. Verify package integrity from
inside that directory with `sha256sum -c SHA256SUMS`. Verify the source
snapshot independently with `cd source && sha256sum -c ../SOURCE-SHA256SUMS`.
The source manifest hash identifies the reviewed bytes, including when the
project has no commit. It will change if those bytes change.

The capture holds the local smoke lock and checks that the source files and
running service IDs remain stable during capture. It excludes the runtime
`.env`, rendered configuration and container logs. Source checks run against
the copied snapshot. The runtime section describes the observed running
images and posture. It does not establish that the images were built from
the captured source, rerun the integration suites, or constitute a hosted
release record. Record review findings against the source manifest hash and
the scope actually examined.

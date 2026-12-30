# Lantern reviewer brief

Lantern is a defensive gateway for evaluating deception, admission control, and
service continuity in a synthetic environment. The public-facing NGINX edge
limits requests and connections. The core gateway asks Go Sentinel for a
deterministic decision. Shadow mode records proposed actions. With enforcement
enabled, eligible reads can be routed to the isolated Labyrinth decoy and
threshold-crossing writes are denied. In either mode, authentication and
authorization remain the responsibility of the protected application.

## What the local evidence shows

| Question | Observed result | Evidence boundary |
| --- | --- | --- |
| Can legitimate journeys complete while Sentinel's rate state is full? | In each of shadow and enforcement mode, 200 synthetic landing, submission, and receipt journeys completed without diversion or denial while 100,000 synthetic peer identities exercised the full 8,192-entry table. Expiry admitted a new peer. | A deterministic Go fixture using the real Sentinel and demo application handlers in-process. At capacity, new peers temporarily lose per-peer rate scoring. |
| Does the aggregate edge limiter shed load and recover? | With a 12 requests/second budget and burst four, two stable client sockets offered 192 requests at approximately 24 requests/second. The edge admitted 100 and rejected 92 before Sentinel. All 48 recovery requests were admitted. | A short, single-edge Compose run. Fairness, sustained service capacity, and coordination across ingress replicas remain open. |
| Does Sentinel failure keep requests away from the protected origin? | Landing and submission each returned marked 503s while Sentinel was paused in fail-closed mode and stopped in degraded mode. All four responses matched gateway audit records without a content-upstream response. An existing receipt worked after restoration. | A disposable Compose run with synthetic data. Demo receipts remain available across Sentinel changes while the origin stays running. |
| Does the demo contain the decoy and restrict private endpoints? | Three direct requests without their required credentials returned 403, including a request from Labyrinth to the core. A separate rollback rehearsal observed routing to Labyrinth with original client credentials and request data removed. | Local Docker trust boundaries and the configured HTTP path. Production isolation depends on the approved proxy topology, workload identity and egress controls. |

The archived local evidence had a separate read-only agent review. The
follow-up reproduced the two application image configuration IDs and linked
the runtime observations to the source snapshot. The archive remains a
separate review artifact. Check the Actions run for the exact GitHub revision.
Published image digests and release provenance are separate release gates. See [local evidence and reproduction](READINESS.md)
and [publication guidance](PUBLICATION.md).

## Service-owner decisions before a pilot

- **Scope and topology.** Identify the service, approved hosts and TLS edge,
  trusted proxies, origin identity, and security boundaries. Define egress
  and access for Labyrinth and restrict it to synthetic data.
- **Safety and availability.** Agree on essential journeys, allowable
  false-positive and rejection rates, latency and recovery objectives, and
  how users complete a journey during an outage. Calibrate using representative
  traffic with service-owner approval. Exercise rollback and durable write
  recovery across dependencies.
- **Privacy and operations.** Set retention, access, and audit-integrity rules.
  Sentinel uses a keyed pseudonym only after threshold crossing. It correlates
  peer IP and User-Agent and can group different users behind a shared address.
  Request events are HMAC hash-chained with `MIRAGE_HMAC_KEY`, and `request_id`
  plus fingerprint stay on the event for reconstruction. Local stdout remains
  non-evidentiary until the retained hash-chained path is used. A fingerprint
  is not a location. Trailing deletion needs a separately retained event count
  and last hash.
  Assign responsibility for alerts, key rotation, vulnerability management,
  and incident response.
- **Assurance.** Have an independent assessor review the candidate and the real
  deployment topology. Retain the reviewed revision, CI and test results,
  released image digests, and verified build provenance. Record service-owner
  authorization and acceptance of residual risks.

The current acceptance scope is local research evaluation. These production
gates apply separately to any critical or public-facing service.

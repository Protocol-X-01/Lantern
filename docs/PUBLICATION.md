# Publication and review readiness

## Current status

Lantern is a Go-first, Docker Compose, single-gateway defensive research MVP.
It has repeatable local evidence for deterministic Sentinel scoring, NGINX
auth-request integration, synthetic Labyrinth diversion, bounded rate state,
aggregate and peer rate limiting, private-service credentials, fail-closed and
degraded outage paths, synthetic journey recovery, and a two-stage public
edge/core boundary. The core gateway requires an ingress credential that only
the public edge injects on its dedicated internal network; the source-tree
regression confirms the Labyrinth cannot use the core as an origin relay.

This is **not** a statement that the project is production ready, government
approved, deployed, or appropriate to protect a real critical service without
substantial service-owner work. It has not been evaluated against a real
origin, public TLS edge, load balancer, multi-gateway topology, representative
traffic, distributed attacks, or independent production assessment.

The local evidence has source snapshot hashes. Record the GitHub review commit
and hosted CI run in the release review. Release SBOM, signed provenance, and
release signature are separate milestones. See the [reviewer brief](REVIEWER-BRIEF.md)
for the scope of the completed local rehearsals.

## Evidence included in this repository

- `go test -race ./...`, `go vet ./...`, and a checksum-pinned Gitleaks CLI source
  scan of the checked-out Git tree (including `.env.example`) in CI. It uses
  the standalone CLI without an organisation action key. The workflow rejects
  tracked runtime `.env` files before scanning.
- `scripts/rate-limit-smoke.sh` for NGINX rendered-policy validation, aggregate
  and direct-peer dry-run, enforcement, explicit 429, audit, and recovery
  behavior.
- `scripts/red-team-smoke.sh` for bounded local adversary-path regressions.
- `scripts/continuity-smoke.sh` for local synthetic journey, constrained
  Sentinel recovery, fail-closed, and degraded-path checks.
- `docs/RATE-SCORING-INVESTIGATION.md`,
  `docs/RED-TEAM-VALIDATION.md`, and
  `docs/CONTINUITY-VALIDATION.md` for measured results and limits.

Sentinel audit events include an edge-generated request correlation value, a
threshold-crossing client fingerprint, a policy-schema version, `MIRAGE_BUILD_ID`,
and an HMAC-SHA256 hash chain keyed by `MIRAGE_HMAC_KEY`. `sentinel verify-audit`
fails if a retained event is altered, removed from the middle, reordered, or
rewritten as non-canonical JSON. Trailing deletion is detected only when
`--expect-events` and `--expect-last-hash` are supplied from a separately
retained head. Queue drops and write failures are case defects. Default stdout
and Docker retention remain `local-not-evidentiary` until `MIRAGE_AUDIT_PATH`
is used. The internal metrics also count audit write failures
and queue drops. The local source-tree default is deliberately `local-unversioned`;
before an invited review or release, set it to the immutable source/image
reference that backs the evidence. A non-secret build label and policy hash are
useful correlation metadata, not artifact provenance; only a committed,
reviewed, hosted run tied to a built image can establish that linkage.

The integration workflow configures two artifacts with a 14-day retention
period. `mirage-local-integration-proof` records the checked-out commit, run
and attempt, the Docker and Compose versions, checksums of checked-in deployment
inputs, and the service image configuration IDs observed after each suite
restores the stack. The collector excludes rendered configuration, container
environment values, and runtime logs. For a local inspection use
`bash scripts/ci-proof-record.sh local-check`.
`mirage-local-integration-diagnostics` records Compose status and Docker
metadata separately. Runtime logs, rendered configuration and environment
values are excluded from both artifact sets.

All scripted public HTTP traffic targets the local loopback Compose demo. The
red-team direct-access and rate-rotation regressions additionally use only
current-project Compose bridge networks for local isolation checks. No suite
contacts a public, third-party, government, or production target. The Labyrinth
contains synthetic content and must never receive real credentials or
production data.

## Local image inventory

With the five-service Compose demo running and Syft installed, run this from the
repository root:

```sh
bash scripts/local-image-inventory.sh
```

The printed directory contains SPDX JSON for each distinct running image, a
service-to-container-to-image mapping, scanner identity, and `SHA256SUMS`.
Recheck the inventory with `sha256sum -c SHA256SUMS` from that directory. The
capture uses local Docker image configuration IDs, never floating tags, and
checks that the containers and images match before and after scanning. It
creates no containers and does not read container environments or logs.

The inventory describes the image filesystem. The Compose bind-mounted
configuration and other runtime inputs are outside it. The checksums establish
file integrity relative to this capture, while a release needs an SBOM and
attestation bound to the published manifest digest and its reviewed source
revision. Treat vulnerability scanning as a separate check.

The [local review capture](READINESS.md#capture-a-local-review-package) can
retain an exact source snapshot alongside its static checks and the observed
running image inventory before a GitHub candidate is available.

For a trusted local capture that still maps to the running backend and Sentinel
images, run:

```sh
bash scripts/verify-local-binaries.sh /path/to/mirage-local-review.package
```

The command verifies the snapshot, rebuilds the two Go binaries with the
captured Dockerfiles and pinned base images, and compares each SHA-256 with the
corresponding executable file in the running container. It disables the build
cache and networking for build steps. BuildKit may still resolve pinned base
image metadata. It exports the rebuild into a private local directory without
replacing or restarting the running services. The new directory contains
checksummed build logs and the executable comparisons, leaving the original
review package intact.

A match shows that the captured source reproduced the deployed application
executable files at the time of observation. It does not cover all image layers,
the running process memory, or registry image manifests and does not supply a
signed release attestation.

For a comparison that also covers the image layers and startup configuration,
run:

```sh
bash scripts/verify-local-images.sh /path/to/mirage-local-review.package
```

It rebuilds two untagged local images, saves the observed and rebuilt images to
private Docker archives, and validates the image IDs and uncompressed layer
hashes. It compares the ordered base layers byte for byte and the full image
startup config apart from Compose's project, service and version labels. The
final layer must contain exactly the expected executable, with matching bytes,
owner, mode and metadata other than timestamps. The report records exact final
layer equality separately. It leaves the live containers and tags alone and
retains both untagged rebuilds and their local archive proof. Registry
publication, runtime configuration and signed release provenance are separate
checks.

For new builds, Compose explicitly supplies `SOURCE_DATE_EPOCH=0` for both
application images. The Dockerfiles also use the epoch for the copied binary's
mtime. When building outside Compose, pass `--build-arg SOURCE_DATE_EPOCH=0`
explicitly. The locally tested Docker driver used the Dockerfile default for
the file timestamp but required the explicit build argument for the image
creation timestamp. [Docker build timestamp controls](https://docs.docker.com/build/building/reproducible-builds/#set-build-timestamps)

To verify reproducibility, capture the current source using the
[local review package command](READINESS.md#capture-a-local-review-package),
then run:

```sh
bash scripts/verify-reproducible-builds.sh /path/to/mirage-local-review.package
```

The tool builds each captured Dockerfile twice with caching disabled, compares
the image configuration IDs, verifies saved uncompressed layer digests, and
checks both image creation and executable modification timestamps. The builds
use the same local builder and architecture and leave the running images and
tags unchanged. The result speaks to reproduction of those local application
images under the recorded build inputs. It does not establish reproducibility
across independent builders, registry manifests or attached attestations.

To exercise the exact reproduced images against the matching source snapshot:

```sh
bash scripts/test-local-candidate.sh /path/to/mirage-local-review.package /path/to/mirage-reproducible-build.proof
```

Use the runner and its helper scripts from the supplied source snapshot. The
runner checks that these files match before starting Docker. It creates a
separate Compose project with disposable credentials, an
automatically assigned loopback port, and the recorded application image IDs.
It verifies the image mapping and Sentinel's source label, rehearses policy
rollback and synthetic Labyrinth routing, then runs the shared-address journey
replay in edge dry-run and enforcement. It repeats enforcement with two Sentinel
replicas behind the same edge. Each replica must process requests. The evidence
ties its build, policy identity, counters, and request IDs to the edge audit.
All rate phases use a
temporary budget of three requests per second with burst two and keep Sentinel
in shadow. The runner verifies the image mapping and restored posture after
returning to one replica. Its application image overrides disable builds. On success the runner
removes its temporary containers, networks, and credential file and prints
the private evidence directory. This is a local candidate smoke result. Hosted
CI, signed publication and external service validation are separate gates.

## Repository setup before remote publication

Record the exact `OWNER/REPO`, whether the repository already exists, its
initial visibility (private or public), and the approved licence and copyright
holder. For a private review under restricted terms, record the approved
sharing terms. Confirm the first commit's author name and email if Git identity
is unset. Keep the local evidence archive outside Git. Share it separately
with approved recipients if needed.

Before inviting reviewers, configure the following in GitHub:

1. Protect `main`; require review and the CI workflow before merge.
2. Enable private vulnerability reporting, Dependabot alerts and updates,
   secret scanning, push protection, and code scanning where the account plan
   supports them.
3. Restrict GitHub Actions to reviewed actions and keep the repository default
   token read-only. The checked-in workflow has only `contents: read`.
4. Add named maintainers/owners, a private security contact route, and a
   coordinated-disclosure policy before inviting external reports.
5. Include the [Protocol-X copyright notice](../LICENSE) and
   [NOTICE](../NOTICE) in the release source.

Use the release candidate section of the pull request template to record a
non-author review against the exact candidate commit and CI run. Retain
successful run evidence and link the candidate to the released manifest
digests. The proof artifact records post-suite running images. Those local
configuration IDs are distinct from registry manifest digests and do not prove
image identity at every point in a suite. A hosted run and release attestation
are still pending. Preserve pressure outcomes and deterministic outage checks as separate
results. When the pressure run sees zero auth timeouts, record pressure-induced
fail-closed behavior as unobserved in that run.

## Release and pilot gates

A public repository release is not a production pilot. Before even a controlled
service pilot, obtain documented approval for the real service's hostname,
TLS/edge topology, trusted-proxy rules, request contracts, rate/error budgets,
privacy retention, observability, incident response, dependency failure mode,
degraded user journey, rollback, and ownership.

Before any production deployment, require independent security assessment,
capacity testing using authorized representative traffic, a shared or edge rate
control design for replicas, key and secret-management review, and a service
owner's acceptance of false-positive and availability tradeoffs.

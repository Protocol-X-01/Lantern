# Contributing to MIRAGE

Thank you for improving the defensive gateway. Contributions should make its
security boundaries more explicit, measurable, or resilient without claiming
protection that has not been demonstrated.

## Before opening a pull request

1. Keep all testing local and synthetic unless the system owner has separately
   authorized a wider scope.
2. Never commit `.env`, credentials, telemetry containing real user data, or
   production topology details. Start from `.env.example` instead.
3. Preserve the architecture boundary: Go Sentinel owns deterministic scoring
   and enforcement; optional intelligence remains asynchronous and advisory.
4. Describe false-positive, availability, privacy, and rollback effects for
   every policy change.
5. Run the applicable checks:

   ```sh
   go test -race ./...
   go vet ./...
   docker compose config --quiet
   gitleaks detect --source . --no-git --redact --no-banner
   bash scripts/smoke-state-test.sh
   ./scripts/rate-limit-smoke.sh
   ./scripts/red-team-smoke.sh
   ./scripts/continuity-smoke.sh
   ```

The smoke scripts require Docker access and an ignored local `.env`; their
public HTTP traffic stays on the loopback synthetic deployment. The red-team
direct-access regression and rate-rotation regression additionally use only
Compose-owned local bridge networks to validate isolation and peer rotation.
They restore `.env` content and original Unix mode, then recreate and
health-check the local stack on exit. The offline smoke-state regression proves
that a concurrent suite is refused and that a subsequent suite recovers policy
content and mode after an interrupted run.

## Review standard

Pull requests should be small, explain their security objective, and include
tests or a clear limitation where testing is not possible. Reviewers should
reject changes that create an origin-forwarding route on Sentinel failure,
permit untrusted callers to set enforcement input, send real data into the
Labyrinth, or let advisory intelligence override deterministic policy.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and
[docs/PUBLICATION.md](docs/PUBLICATION.md) for release and deployment gates.

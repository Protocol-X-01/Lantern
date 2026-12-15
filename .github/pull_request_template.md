## Summary

Explain the security or operational outcome, not only the implementation detail.

## Safety and scope

- [ ] No credential, real-user data, production endpoint, or private topology was added.
- [ ] Changes preserve Go Sentinel as the sole deterministic enforcement authority.
- [ ] Model/intelligence code remains advisory-only and cannot alter routing or policy.
- [ ] Any changed rate, outage, identity, or deception policy has documented false-positive and availability effects.

## Validation

- [ ] `go test -race ./...`
- [ ] `go vet ./...`
- [ ] `docker compose config --quiet`
- [ ] Relevant local smoke test(s) were run, or the reason they were not is stated.

## Review notes

List residual risk, deployment assumptions, and rollback considerations.

## Release candidate review

For release candidates, record the exact source commit, successful CI run,
image manifest digests, and links to the associated SBOM and provenance.
Record the non-author reviewer, review scope, unresolved findings, and how
each finding was resolved or accepted.

For continuity evidence, record whether pressure-induced 503 responses were
observed and provide the submission, accepted, 503, and recovered-reference
counts. Record the stopped and paused Sentinel checks separately.

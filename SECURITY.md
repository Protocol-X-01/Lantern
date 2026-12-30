# Security policy

## Scope and status

Lantern is a defensive research MVP evaluated against a synthetic, single-edge
Docker Compose deployment. The [reviewer brief](docs/REVIEWER-BRIEF.md)
records the scope of the local evidence. The protected application must enforce
its own authentication and authorization. Hosted release assurance and
real-service assessment are separate reviews.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting when it is enabled for this
repository. Do not open a public issue for a suspected
vulnerability before the maintainer has had an opportunity to assess it.

Until private reporting is configured, contact the repository owner through an
existing private channel. Do not include credentials, personal data, target
details, or exploit traffic captures in a public issue, pull request, or
discussion.

A useful report states the affected revision, preconditions, a minimal safe
reproduction against the local synthetic stack, impact, and suggested
mitigation. Reports against systems outside this repository require separate
authorization from their owners.

## Safe research boundary

Only test the local Compose deployment or systems for which you have explicit
authorization. Do not direct scanners, load generators, exploitation tooling,
or deception probes at third-party, government, production, or public-facing
systems based on this project.

## Supported line

Before the first tagged release, fixes target the default branch. A release policy, maintainer contact route, and
coordinated-disclosure timeline must be confirmed by the repository owner
before a public release.

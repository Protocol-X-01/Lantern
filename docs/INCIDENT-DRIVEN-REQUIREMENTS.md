# Incident-driven requirements for Lantern

## Reference incident and known facts

This document uses the DWP cyberattack publicly updated on 29 November 2026 as the motivating case. DWP says it is investigating an attempt to gain unauthorised access with the NCSC and Government Cyber Coordination Centre. Some DWP online services were unavailable while the department worked to restore them safely. DWP said regular benefit and pension payments continued and that, at that update, there was no evidence of customer-data loss. The investigation was active and DWP explicitly did not publish the intrusion path or full impact.

Primary source: [DWP service-disruption and cyberattack updates](https://www.gov.uk/government/news/temporary-disruption-to-some-dwp-online-services). This is a reference case for product requirements, not a claim that MIRAGE would have prevented that incident. No public information reviewed here establishes that the attack was AI-assisted or entered through a web portal.

## External threat context — FBI Countershift

On 30 November 2026, the FBI announced Countershift, a 90-day cyber defense and resilience campaign. The FBI frames six shifts: faster automated intrusions, stolen machine credentials, malicious trusted updates, unsafe integration of AI/super-intelligence tools, AI-assisted impersonation to gain real accounts, and attacks that disrupt recovery. Its corresponding actions include machine-speed defense, secure machine identities/software/AI, stronger identity verification, and operating through disruption. See the [official FBI Countershift page](https://www.fbi.gov/investigate/cyber/countershift); [Axios's launch report](https://www.axios.com/2026/11/30/fbi-program-ai-cyberattacks) gives the 1 March 2027 end date and participating-agency details.

This is strategic context, not evidence that Lantern is effective against those threats. It strengthens the current rate-scoring priority: automated, distributed activity cannot be handled by a per-IP counter alone, and an aggregate rate limiter is a service-protection control, not attacker identity. The project crosswalk is:

| Countershift priority | MIRAGE status and next requirement |
| --- | --- |
| Defend at machine speed | Go policy is deterministic and local, but its signals cover selected URI, User-Agent and rate patterns. Add measured aggregate controls and keep emergency actions explicit and auditable. |
| Secure machine identities | Ingress, Labyrinth, and the combined Sentinel/protected-origin boundary use different credentials. Host/Docker daemon stays trusted. Production needs per-service identity, rotation, least privilege and revocation. |
| Secure trusted software | Runtime and builder images are pinned and local images can be inventoried. Release-bound SBOM, signed provenance and verified updates still require an immutable candidate and hosted evidence. |
| Secure and harness AI | Optional model adapters are unconfigured and cannot enforce. Preserve this policy boundary; any future AI use needs narrow data, human approval where consequential, and failure isolation. |
| Verify who gets access | The demo origin requires per-record receipt credentials. Real user authentication, account recovery and detection of valid-account misuse remain service integration work. |
| Operate through disruption | Local fail-closed/degraded and recovery tests pass for a synthetic journey. A service owner must define essential journeys, alternate service, recovery targets and rollback before real integration. |

## What MIRAGE could contribute

- Detect and record selected reconnaissance patterns at a web edge.
- Divert sufficiently suspicious requests into a synthetic, isolated environment, if an operator has enabled enforcement and validated the policy.
- Give incident responders another containment and observation option during a web-facing attack.

Lantern cannot currently establish identity, stop valid-account misuse, prevent exploitation of an application or dependency, contain lateral movement, recover unavailable services, or determine an attacker’s initial access path. Deception routing is not access control.

## Requirements before any critical-service pilot

1. **Availability policy per service class.** Define what happens when Sentinel is slow, unhealthy, saturated or unreachable. The local single-origin Compose gateway offers operator-selected `fail_closed` (503, no origin forwarding) and `degraded` (static 503 support page). General origin forwarding during Sentinel failure was removed because it creates a direct policy-evasion path. The default is `fail_closed`; posture never changes automatically. A production service must approve, tailor and rehearse its own option.
2. **Protect essential user journeys.** Inventory sign-in, urgent reporting, payment status and other critical journeys. Establish which signals may divert each journey, and how authenticated or otherwise verified sessions are treated. Avoid decisions based on User-Agent or source IP alone.
3. **Prove false-positive and evasion behavior.** Build a representative, privacy-reviewed replay corpus with normal assistive technology, mobile, low-bandwidth, shared-network/NAT and API-client traffic. Test protocol and encoding variations, route normalization, session sequences, burst traffic and attacker rotation. Set acceptance limits for false diversion and missed detection before enforcement.
4. **Exercise overload and recovery.** Test concurrency, CPU/memory ceilings, log back-pressure, Sentinel restart, dependency failure, NGINX restart, state loss and recovery. Measure service latency and availability under attack-like traffic. Current rate state is single-process memory and has an 8,192-client cap with a documented fail-open rate signal for new clients at saturation.
5. **Integrate with existing controls.** Place MIRAGE behind a trusted TLS edge and alongside the approved WAF, DDoS protection, identity provider, application telemetry and incident-response workflow. Document trust boundaries and ensure the origin cannot be reached directly.
6. **Decoy containment and evidence.** Keep decoy data synthetic, block decoy egress, keep submitted/body-bearing requests out of the decoy, monitor attempted escape paths, and centralize integrity-protected event and access logs with retention, alerting and privacy controls. Sentinel now HMAC-hash-chains request events with `MIRAGE_HMAC_KEY` and treats a queue drop as a case defect. Default local stdout and Docker retention remain non-evidentiary until `MIRAGE_AUDIT_PATH` retains a verified copy. Trailing deletion needs a separately retained event count and last hash. That path is not WORM storage, and a fingerprint is not attacker location.
7. **Safe operations.** Provide a tested canary rollout, operator kill switch, rollback, configuration approval, runbooks, on-call ownership and outage communications. Use shadow mode against approved traffic before any diversion.
8. **Assurance and authorization.** Produce a threat model, data-protection assessment, dependency/image inventory, signed build provenance, vulnerability-management evidence, independent penetration-test results and control mapping required by the service owner. A government deployment also needs its system-specific authorization and risk acceptance; a local MVP cannot supply that authorization.

## Recommended development order

1. Add explicit per-service outage postures and a tested operator-controlled degraded journey; keep shadow mode as the default and require a separately reviewed emergency access path.
2. Add session/context signals and policy tests that protect known-good essential journeys while escalating multi-signal reconnaissance.
3. Build a replay and load-test harness with measurable false-diversion, detection, latency and recovery objectives.
4. Add central, privacy-reviewed telemetry and responder runbooks.
5. Only then integrate a real non-production application behind its approved edge controls and seek an independent assessment.

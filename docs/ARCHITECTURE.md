# Lantern architecture

**Lantern** is the adaptive defensive system. The **Labyrinth** is its isolated deception environment: a branch presented to traffic only when a deterministic policy and the service's approved operating posture permit it.

The design uses defence in depth. Every layer has a distinct job, and no single detector or decoy is treated as the security boundary.

```mermaid
flowchart LR
  Client[Public clients]
  Delivery[External delivery<br/>TLS · DDoS · coarse limits]
  Identity[Identity and session controls<br/>authentication · authorization]
  Edge[Public edge NGINX<br/>only published local service]
  Gateway[Core NGINX gateway<br/>requires ingress credential]
  Sentinel[Go Sentinel<br/>deterministic evidence and policy]
  Origin[Protected application<br/>private origin]
  Labyrinth[Labyrinth<br/>synthetic isolated decoy]
  Ops[Central telemetry<br/>SOC · incident response]
  Continuity[Service continuity<br/>degraded journeys · operator posture]

  Client --> Delivery --> Identity --> Edge
  Edge -->|dedicated ingress network + token| Gateway
  Gateway <--> Sentinel
  Gateway -->|normal / shadow| Origin
  Gateway -->|approved high-confidence deception| Labyrinth
  Gateway -. events and health .-> Ops
  Sentinel -. reason-coded events .-> Ops
  Ops -. approved response changes .-> Sentinel
  Continuity -. tested service posture .-> Gateway
```

## Layer responsibilities

| Layer | Responsibility | Boundary |
| --- | --- | --- |
| External delivery | TLS termination, volumetric DDoS controls, coarse request limits, trusted forwarding metadata | Production integration requirement; remain independently useful if Lantern is unavailable |
| Identity and session | Authentication, authorization, MFA, session lifecycle and user-specific risk context | A source IP or browser label never substitutes for user identity |
| Public edge NGINX | Receive untrusted traffic, apply host/header/body/connection and rate bounds, erase client-supplied routing credentials, then inject a private ingress credential | It is the only host-published Compose service; it is not the Sentinel policy decision point |
| Core MIRAGE gateway | Verify the ingress credential, ask Sentinel, apply approved routing and gateway credentials, preserve origin/deception boundaries | The multi-homed component accepts only the outer edge; it must not be usable as a relay by a protected or decoy peer |
| Go Sentinel | Score explicit evidence, explain the score, apply the deterministic policy and emit audit events | Models and decoys cannot change its decision; threshold-crossing requests with unsafe/body-bearing semantics are denied rather than sent to the decoy |
| Labyrinth | Present synthetic, instrumented services to selected suspicious traffic | No real user data or secrets; no path back to production; restrict egress |
| Application and data | Enforce application authorization, validate inputs, protect data and constrain service identities | Assume a request may reach the application; Lantern is not the application's authorization layer |
| Operations and response | Centralize protected telemetry, alert, investigate, approve policy changes and rehearse recovery | Preserve evidence and assign a human owner to consequential posture changes. Local Sentinel stdout is not evidentiary until a verified hash-chained copy is retained |
| Service continuity | Maintain essential tasks through explicit degraded or containment modes | Per-service posture, user impact, recovery objectives and operator controls must be tested before enforcement |

## Request handling

1. Public traffic reaches the organization's approved delivery controls. In the local Compose MVP, the public entry point is the loopback-published outer edge. Trusted proxy addresses are configured explicitly; arbitrary client-supplied forwarding headers are discarded.
2. The application authorizes its own resources independently of Sentinel. Production integration must also supply authentication and account-level authorization.
3. The outer edge applies its transport limits and rate policy, clears client-controlled MIRAGE headers, and injects the ingress credential only on the dedicated `gateway_ingress` network.
4. The core gateway rejects a request without that credential before it makes a Sentinel auth subrequest. Sentinel receives a minimized observation, calculates a deterministic score, and records reasons.
5. In **shadow mode**, Sentinel records both the effective result (`allow`) and the would-enforce result while the core gateway sends traffic to the protected origin.
6. In **enforcement mode**, only a threshold-crossing `GET`/`HEAD` request with no indicated body can select the synthetic Labyrinth. A threshold-crossing unsafe or body-bearing request is denied before the protected origin or decoy receives it. In shadow mode, it remains on the protected origin but records `would_decide=deny`. The decoy contains no production credentials or data.
7. Telemetry reaches the authorized monitoring path. Advisory model analysis, if later connected, is asynchronous and cannot write scores, thresholds or routes.
8. If a dependency fails, the service follows its explicitly selected and rehearsed outage posture. Do not silently choose between availability and containment.

The synthetic origin demonstrates per-request application authorization. A
successful submission issues a random receipt credential, and status lookup
requires that credential for the specific reference. This grants access to one
synthetic record and does not authenticate a person or an application account.
The origin stores only the credential digest in its bounded volatile store.
The protected route forwards the original request to the application. The
Labyrinth route sends a fixed `/` request, preserving GET or HEAD but stripping
the original path, query, body, and all client-supplied headers. It adds only
the proxy's own headers, the Labyrinth credential and the edge request ID.
Labyrinth validates the canonical request and logs the request ID and HTTP
status. Responders use that ID to join the decoy response to the original
classification and reason codes at the core and Sentinel. Raw inputs are
unavailable from the decoy record by design. Sentinel's auth subrequest receives
neither Authorization nor Cookie.
Receipt responses use
`Cache-Control: no-store`. Real services still need their own authenticated
sessions, authorization and token lifecycle controls.

## Current implementation versus target

The local Compose MVP implements two NGINX stages: a loopback-published outer edge and an un-published core gateway. The edge joins a Docker bridge for host-port publication plus the dedicated internal ingress network. The core is the only component that spans the Sentinel-control, protected-origin, deception-origin, and ingress networks. It requires an ingress credential before any relay. Sentinel and the protected origin use the gateway credential. Labyrinth has a separate credential and joins only the internal deception network. The posture check verifies its two network members, the lack of a non-loopback default route, and rejection of the protected-side credential. In this model Docker-daemon and host administrators remain trusted. The edge itself retains a default Docker route for host-port publication. Sentinel HMAC-hash-chains request events with `MIRAGE_HMAC_KEY` and records queue drops as case defects. Default Docker and stdout retention remain local and non-evidentiary until `MIRAGE_AUDIT_PATH` retains a copy that `sentinel verify-audit` accepts. That local chain detects alteration of retained events; trailing deletion needs a separately retained head. It is not WORM storage and it does not locate an attacker. A real deployment still requires explicit network and egress policy, production edge delivery, identity and session integration, application authorization, centralized evidence storage, service-specific degraded journeys and organizational incident response.

The current single-origin Compose gateway offers two operator-selected Sentinel-outage policies: `fail_closed` returns HTTP 503 without forwarding, and `degraded` returns a static support page. Both fixed policy files are mounted by name; a startup allowlist validates the selected environment value before rendering the include, rather than using it in a Compose host path. General origin forwarding on Sentinel failure has been removed. Neither posture is selected automatically. This single-service selection is not yet a multi-service policy engine. Before a pilot, define and test the authorized response for each service class, including Sentinel failure, overload, loss of logging, and emergency rollback.

## Why “Labyrinth” remains part of MIRAGE

The Labyrinth captures the original idea: suspicious actors can be given a controlled synthetic environment that produces useful defensive observations and wastes attacker effort. MIRAGE names the whole system because deception only works responsibly when surrounded by independent prevention, identity, application security, service continuity, monitoring and response controls.

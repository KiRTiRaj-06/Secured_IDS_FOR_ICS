# Traffic player and integrated IDS dashboard plan

Prepared 26 November 2026. Planning only; no runtime or application changes.
The separate-dashboard architecture and ownership checklist in
[`ids-dashboard-checklist.md`](ids-dashboard-checklist.md) supersede any earlier
suggestion to extend the existing presentation console as the IDS dashboard.

## Outcome

One separate local IDS dashboard lets the presenter select MQTT, DNP3, or the combined
DNP3-to-MQTT path; start, pause, resume, and stop traffic; adjust the generation
rate; launch bounded scenarios; and inspect measured traffic, delivery evidence,
local IDS findings, and confirmed Wazuh alerts together.

## Current implementation, verified from source

| Capability | Existing implementation | Remaining work |
| --- | --- | --- |
| Live traffic | `process_simulator.py`, `dnp3_live_gateway.py`, shared outstation state | Traffic starts with services; add runtime session controls and rate changes |
| Presentation | `presentation.html`, `/api/overview` in `hmi_server.py` | Build a separate IDS dashboard and service, reusing suitable data collectors |
| Packet rates | `capture_metrics.py` reads rotating PCAPs and calculates packets/s and bytes/s | Show both rates, collection health, direction, history, and observation point |
| Delivery evidence | `flow_evidence.py` and stage receipts | Add session-aware delivery tracking and explicit timeout/unknown states |
| Network IDS | Live Suricata at MQTT broker and DNP3 relay; protocol/function and volume rules | Surface sensor health, associate alerts with links, tune normal-traffic noise |
| Telemetry IDS | Python range, rate, sequence/replay, flood, and stale-sequence checks | Add independent silence watchdog and player-state awareness |
| Scenarios | `live_attack.py`, `lab_scenarios.py`, PowerShell launchers | Add authenticated UI orchestration, cancellation, and recovery |
| Availability fault | `run-interruption.ps1` pauses a simulated service temporarily | Provide a separately labelled, automatically recovered interruption control |
| Wazuh | JSONL collection and manager-rule templates | Verify current ingestion; query indexed alerts from the custom backend |

This was a source review, not a new running-stack verification. Existing docs
contain older statements superseded by code: DNP3 function rules exist, but the
relay's source allowlist only generates alerts and does not reject connections.
Zeek deep parsing and the MQTT/DNP3 dataset models remain offline capabilities.

## Phase 1 — Establish the baseline and session contract

Start the existing lab and preserve one benign capture and one scenario result
per protocol. Validate Suricata rules using the pinned container version. Trace
one newly generated alert through the Wazuh agent, manager, and indexer.

Define a session with `session_id`, selected mode, requested rate, actual rate,
start/end times, state, active scenario, and recovery status. Use the lifecycle
`idle -> starting -> running -> paused -> running -> stopping -> stopped`, with
explicit error states. Reset starts a new session and preserves prior evidence.

Done when both protocols have fresh baseline evidence and unavailable components
are explicitly identified instead of appearing healthy.

## Phase 2 — Build real traffic controls

Add a dedicated local lab controller and authenticated operator API. Keep the
existing remote telemetry gateway read-only. Reuse authentication patterns from
`it_ot_gateway.py`; do not add privileged actions to the unauthenticated HMI API.
Use a fixed scenario/service allowlist, role checks, request-origin/CSRF protection,
bounded parameters, and a single active session. Do not mount the Docker socket
in the browser-facing service or accept shell commands or arbitrary targets.

Use a private control channel to cooperative generator/scenario workers. Require
worker acknowledgements before displaying a transition as complete. Separate the
tank simulation clock from telemetry publication so pause/rate changes do not
accidentally change process physics. Define the modes as:

- MQTT: direct process telemetry to the broker and local subscribers.
- DNP3: master/outstation request-response traffic; MQTT forwarding disabled.
- Combined: DNP3 polling followed by MQTT publication and downstream reception.

The UI offers Start, Pause, Resume, Stop, and New session, plus validated MQTT
messages/s and DNP3 polls/s controls. Keep the current DNP3 minimum poll interval
until measured performance justifies a change. Pause stops generated application
traffic; protocol keepalives, acknowledgements, and retries may remain visible.
Stop cancels scenarios and restores temporary faults as well as stopping generators.

Done when duplicate clicks cannot create duplicate workers, rate changes affect
measured traffic, and stop/restart recover reliably after worker failures.

## Phase 3 — Make flow and delivery visible

Build a separate IDS dashboard while preserving the existing console. Put player controls
at the top, topology in the centre, rates underneath, and alerts/scenarios alongside.
Show the actual broker fan-out to HMI and DMZ, and both DNP3 request and response
directions. The remote dashboard consumes the DNP3-derived stream today; explicitly
show inactive downstream paths in other modes unless their routing is extended.

Display packets/s, bytes/s, application messages/s, poll success/timeout counts,
last receipt age, and rolling rate charts. Label capture interface and direction;
relay observations and broker fan-out must not be summed as unique delivered packets.
Sample metrics in a backend worker independent of the number of browser viewers.
Handle capture rotation, warm-up, stopped sensors, and missing files explicitly.

Animate from observed events. Show text and colour states: flowing, paused,
delayed, timed out, disconnected, and unknown. Use application receipts for delivery
and capture counters for network activity. A missing latest HTTP receipt can mean
the browser has not fetched that sample; it is not proof of packet loss. Define
expected consumers, deadlines, and application acknowledgement semantics before
reporting delivery percentages. Report confirmed drops only with drop/enforcement
evidence; TCP retransmissions can hide network loss from the application.

Done when changing the rate changes measured charts, interruption stops the affected
path, and a disabled capture sensor shows unknown monitoring status rather than
zero network traffic or a healthy link.

## Phase 4 — Connect scenarios to visible effects and IDS findings

| Scenario control | Expected visible effect | Evidence to show |
| --- | --- | --- |
| MQTT false data | Abnormal received value interleaved with normal telemetry | Range alert and affected trace |
| MQTT replay | Repeated/regressing sequence | Replay alert and sequence comparison |
| MQTT flood | Increased measured volume | Rate/flood findings; delivery impact only if measured |
| MQTT restricted topic | Monitored topic activity; normal telemetry may continue | Suricata topic signature |
| DNP3 unapproved master | Additional connection attempt | Relay source-policy finding; currently forwarded |
| DNP3 function requests | Read-only policy violation visible to sensor | Function signature; do not infer successful operation |
| DNP3 bounded flood | Higher request/packet volume | Sensor result and observed poll performance |
| Controlled interruption | Poll timeout, stale data, or missing delivery | Fault timeline and recovery; label as an injected fault |

Reuse existing bounded scenario implementations, adding cooperative cancellation,
duration/count caps, worker leases, and cleanup. Allow one scenario at a time for
the first version. Record baseline, start, stop, first detection, effect, and recovery.
Show scenario execution, detection, delivery effect, and Wazuh confirmation as
separate outcomes. Missing detection is a visible result, never a fabricated alert.

Done when each scenario can be launched and stopped from the console and its
expected effect can be checked against collected evidence.

## Phase 5 — Give the IDS an active role in the console

Show sensor status, last heartbeat, last processed event, capture drops where
available, detection counts, severity, source/destination, rule, and affected link.
Clicking a finding opens the relevant traffic interval and scenario details.
Distinguish benign protocol visibility and authorized HMI operations from policy
violations. Group repeated findings while retaining occurrence counts and evidence.

Add a watchdog that checks silence even when no MQTT callback arrives. Suppress
expected stopped/paused traffic alarms using acknowledged player state; an
unexpected worker or sensor failure must still raise a health event.

Default to detection. A later optional containment mode can enforce a temporary
lab relay/source policy, with expiry, an audit event, and explicit blocked counters.
Implement and test enforcement separately before showing an IDS alert as a block.
Live dataset ML and generic DNP3 replay detection are separate research workstreams.

Done when each scenario highlights a relevant finding/link, stopping a sensor
produces a health warning, and benign runs are distinguishable from attack runs.

## Phase 6 — Bring Wazuh alerts into the custom dashboard

Preserve the ingestion path:

`Suricata / Python IDS -> alerts.jsonl -> Wazuh agent -> manager -> indexer`

Add a server-side Wazuh connector that searches the actual installed alert index
pattern using the indexer API. Wazuh documents programmatic alert search through
its [indexer API](https://documentation.wazuh.com/current/user-manual/indexer-api/index.html)
and provides [query examples](https://documentation.wazuh.com/current/user-manual/indexer-api/getting-started.html).
Use a read-only account, verified TLS, server-side credentials, bounded polling,
timeouts/backoff, and a cursor with overlap plus deduplication for delayed indexing.
Confirm installed version, endpoint, index pattern, and field mappings first.

Feed fast local alerts and Wazuh-indexed results into the same dashboard backend.
Add a stable event ID to normalized local alerts and preserve it through indexing.
Retain session/scenario/trace IDs where available; label Suricata associations based
on endpoints and time windows as correlations, not exact trace matches.

Show local detection time, Wazuh rule/level, indexing confirmation, and measured
ingestion delay. Keep local severity separate from Wazuh severity. Use states such
as locally detected, indexed in Wazuh, overdue, and connector unavailable; do not
claim intermediate agent/manager delivery without evidence. Deduplicate mirrored
events. Keep local monitoring operational during Wazuh outages and reconcile later.

Wazuh supplies indexed security findings/history. Capture and receipt collectors
remain the source of immediate packet rates and delivery measurements.

Done when a new alert is visible locally, then verified in Wazuh and enriched in
the same console, without double counting. Verify disconnect/reconnect recovery.

## Delivery order and final demonstration

Implement phases 1–3 first for the usable player, then scenarios and IDS visibility,
then Wazuh enrichment. Reuse appropriate existing Python services and collectors;
the IDS dashboard has its own service and interface.

Final acceptance: open console -> select combined mode -> start -> change rate ->
launch bounded MQTT scenario -> inspect matching detection -> run a controlled
interruption -> observe timeout and recovery -> confirm indexed Wazuh alert ->
stop with no scenario worker or temporary fault left active. Repeat relevant checks
in MQTT-only and DNP3-only modes. Preserve results, timestamps, and capture evidence.

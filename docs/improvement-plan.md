# Demonstration improvement plan

Updated: 2 December 2026. Scope: simulated industrial IDS and a small SIEM-style
investigation console. This plan records implementation separately from live
validation. It does not certify that the original ML/DL proposal is complete.

## Demonstration contract

Normal measurement journey -> saved baseline -> bounded attack -> measurable
change -> local detection -> evidence investigation -> recovery observations.

The same measurement crosses DNP3, MQTT and HTTP; it is not the same packet.
The HMI is an operator view, not a required forwarding hop. Detection does not
mean blocking. Request signatures do not prove a DNP3 control operation executed.

## Milestones and acceptance checks

| Milestone | Work | Acceptance | Current status |
| --- | --- | --- | --- |
| A. Unified presentation | Three console views: normal flow, comparison, investigation; distinct DNP3/MQTT monitoring points; direct tank reference | Explain the measurement path from one screen, with stale/pending evidence explicit | Implemented locally; full-stack rehearsal pending |
| B. Durable baseline | Server-side 30-second baseline, run ID, archived samples and bounded timeline | Refresh/restart preserves a completed baseline; missing traffic is unavailable; attacks cannot start during baseline collection | Implemented; local regression checks passed |
| C. Scenario evidence | Shared launch/report ID, execution status, separate detection/correlation/indexing outcomes | FDI, replay, flood and suspicious DNP3 request each produce their own result; failed/cancelled runs stay distinct | Launch/report linkage implemented; fresh live runs pending |
| D. Investigation | Group repeated findings, filter by point/severity/text, inspect raw evidence | Source, rule, explanation, time, count and attribution visible; uncorrelated network findings never become exact matches | Implemented over bounded recent local evidence |
| E. Network placement | Review current Compose topology, move higher-tier MQTT/enterprise services to deliberate zones, enforce permitted paths | DNP3 field traffic stays in lower zones; MQTT is captured at the higher boundary; no accidental bypass path; regression and PCAP verification | Planned |
| F. Readiness and capture | Engine health checks, capture process heartbeats, startup readiness gate, packet-reference preservation | Stopped engine/capture is identified even if old files exist; captures referenced by experiments are preserved before rotation | Partial: recent packet evidence and follower status shown; engine/process health not certified |
| G. Repeatable evaluation | Independent benign/attack runs, manifests, false alerts/run, delay, rule coverage and recovery observations | At least three independent runs per demonstration scenario plus benign controls; failed detections retained; report regenerated from evidence | Planned |
| H. Documentation and delivery | Reconcile stale audits, architecture and startup guide; presentation script, screenshots and backup recording | Another user can reproduce the demo; all claims match implementation and recorded results | Plan and new entry-point instructions added; broader reconciliation pending |
| I. Approved ML scope | Train optional telemetry RF with session splits; compare rule-only and combined detections; investigate MQTT false positives | Live inference is visibly identified and evaluated; offline dataset metrics kept separate; LSTM/SHAP only if retained in approved scope | Planned; existing offline RF models are not live packet models |

## Current implementation slice

### Logical PLC training extension, 2 December

Three generic logical PLCs now share the simulated process and DNP3 outstation:
storage tank, pump activity and utility reservoir. Asset-tagged telemetry is
preserved in the HMI, company view, IDS history, alerts and receipts. The training
architecture is at `/plant` on port 8090. MQTT scenarios accept an allowlisted
logical PLC target; DNP3 scenarios still address the shared endpoint. See
[scope, research and implementation](training-plant.md). This is a fictional
utility model with no reactor or safety-system logic. Independent PLC isolation
and per-asset communication-loss detection are not implemented.

### Company viewer deployment, 2 December

The company-style read-only dashboard is deployed locally at
`http://127.0.0.1:8091/`, with live DNP3-derived lab telemetry. It uses the existing
viewer/admin accounts and displays receipt freshness, the latest 20 measurements,
delivery traces and out-of-range values. This represents remote company access;
it is not a public deployment or a separate enterprise host/network.

Verified on the running lab: viewer login, fresh telemetry, session restoration
after reload, mobile layout, absent command route, logout and no JavaScript
exceptions. A bounded FDI run `company-fdi-1796193942983` displayed 125%, generated
OT-RANGE-001 with its attack ID, and recovered to 100% after injection ended.
This is one demonstration run, not the required repeated evaluation campaign.

The DMZ sensor restart loop was corrected by selecting explicit libpcap capture
(`--pcap=any`). The engine started with zero restarts during verification and
generated flow statistics. Its high-volume rule detection remains to be tested.
Network topology, general engine-health readiness gates, multi-scenario repeated
evaluation, Wazuh indexing and live ML remain incomplete.

See [company dashboard deployment](company-dashboard.md) for verification artifacts.

- Entry point: `http://127.0.0.1:8092/`, with the existing viewer login.
- Operator HMI and enterprise-view links use the default ports 8090 and 8091.
  Custom port users must open their configured URLs separately.
- Monitoring point 1 is DNP3 at the relay; point 2 is MQTT at the broker.
  The existing broker is still on `ot-lab`; the console explicitly says so.
- Process simulator gives direct tank-reference messages trace IDs. HMI records
  these separately so they do not replace the DNP3-derived HMI receipt.
- Baseline actions require administrator credentials and local same-origin JSON,
  just like scenario actions. The normal baseline and scenario launch are mutually
  exclusive within the dashboard. External/manual attacks can still contaminate a
  baseline: the presenter must establish a quiet, benign interval.
- Baseline samples and timeline are stored in `reports/demonstration/state.json`.
  Completed/insufficient baseline snapshots get separate run-ID files. The recent
  timeline retains 300 samples; this is not long-term SIEM storage.
- Restart during baseline collection marks it interrupted. Restart during a
  recorded scenario marks execution interrupted. Missing detection reports remain
  unavailable, not successful.
- Fresh packet evidence means a capture timestamp within 15 seconds. It does not
  certify process health; idle HTTP capture may legitimately have no fresh packets.
- Incident counts are local alert records within bounded file tails, not packet
  counts. Grouping separates rule, sensor, endpoints, lab attack ID and minute.
- Completed scenario reports remain in `reports/live-runs`. DNP3 signature
  attribution remains a time-window association, not exact causal proof.

## Implementation order after this slice

1. Run regression checks and browser QA for the new console.
2. Build/start the lab and validate one benign measurement journey with the viewer
   open. Capture concrete DNP3, MQTT and application receipt evidence.
3. Record a baseline and exercise the four primary scenarios, one at a time.
   Inspect the run-linked report and verify recovery observations after each.
4. Add readiness gates and durable per-experiment capture references before
   reorganizing network zones. Then validate both sides of the new boundary.
5. Run independent repetitions, build the evaluation report and verify Wazuh
   forwarding with one fresh identifiable alert.
6. Reconcile all documentation and record the final presentation. Complete the
   separately approved live ML scope without representing offline RF as live ML.

## Presenter walkthrough

1. Run `scripts/start-demo.ps1 -Build`, sign into the IDS console and enterprise
   viewer, and keep the viewer open to generate API receipts.
2. In Normal flow, explain the tank reference, DNP3-derived publisher value,
   HMI, gateway and viewer receipts. Show matched/pending traces honestly.
3. With no manual scenarios running, enter the admin password and record a
   30-second baseline. Confirm DNP3/MQTT evidence is sufficient.
4. Select MQTT false-data injection, enter the admin password, and start it.
   Compare the direct tank reference with received values. Use Compare attack
   for rate changes, execution interval and the completed detection result.
5. Open Investigate, filter to MQTT boundary and inspect OT-RANGE-001. Show its
   value, source, timestamp and exact lab attack ID. Do not imply packet capture
   linkage unless such a reference is present.
6. Show fresh normal readings after injection ends. Repeat with telemetry replay,
   bounded flood and a suspicious DNP3 request, explaining their different evidence.

## Checks

Run `python -m unittest discover -s scripts -p 'check_*.py'` from the project.
Local checks and browser fixtures do not certify Docker sensors, real captures,
attack detection or Wazuh indexing. Save fresh full-stack results separately.

Browser checks on 1 December used isolated fixture responses: all three views,
evidence inspection, search filtering and 390px mobile overflow passed with no
JavaScript exceptions. Desktop screenshots were visually inspected. These are UI
test fixtures, not measured live attack results.

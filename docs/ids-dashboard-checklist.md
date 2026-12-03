# Separate IDS dashboard: implementation and manual checklist

Planning only, 26 November 2026. The existing Flow console (`127.0.0.1:8090/demo`),
Operator HMI (`127.0.0.1:8090/`), and remote viewer (`127.0.0.1:8091/` by
default) remain separate. Build a fourth, dedicated IDS dashboard, proposed at
`127.0.0.1:8092` if available. That address is proposed and does not exist yet.

## Monitoring scope

The dashboard should observe the entire **simulated** lab path, with explicit
coverage and health indicators at each point:

`Tank / soft PLC -> DNP3 outstation <-> relay <-> master -> MQTT broker`

`MQTT broker -> HMI` and `MQTT broker -> DMZ gateway -> remote viewer`

The process also publishes direct MQTT telemetry to the broker. HMI and DMZ are
separate subscribers; HMI does not forward traffic to the DMZ. The outstation
reads the simulated process through shared state, not a PLC network packet.
The remote viewer is currently a local simulation, not a real company deployment.

| Point | Existing evidence | Dashboard work / limitation |
| --- | --- | --- |
| Process / outstation | Shared state and process telemetry | Show process freshness; no network capture for shared state |
| DNP3 relay | Suricata sensor, rolling capture | Show rates, detections, and request/response health; validate direction and sensor coverage |
| Master to broker / broker fan-out | Broker Suricata, capture, application receipts | Show MQTT rates and separate HMI and DMZ delivery; capture counts are interface observations |
| DMZ gateway | Gateway events, MQTT receipt, truncated HTTP-header capture | Display gateway health and API activity; headers do not prove JSON delivery |
| Remote viewer | Authenticated API response receipt when the browser polls | Show last observed receipt and its age; lack of a matching sample is not proof of packet loss |
| Wazuh | Collection and rule templates | Confirm agent-to-indexer pipeline; indexed alerts are not a full packet feed |

## Implementation checklist

### 1. Baseline and design

- [ ] Rehearse current lab and record healthy traffic and sensor status; test Suricata rules.
- [ ] Inventory observation points, data retention, event identifiers, and current gaps.
- [ ] Define separate dashboard API, roles, topology, session states, and health model.

### 2. Separate dashboard and monitoring backend

- [ ] Add a dedicated service and UI, bound to loopback on a configurable port; preserve the three existing interfaces.
- [ ] Reuse existing capture, receipt, alert, and sensor data through a backend collector; avoid depending on the Flow console being open.
- [ ] Draw both broker branches and show node/link health, last event, protocol, packets/s, bytes/s, message rates, and rolling history.
- [ ] Show capture/collector failures and unknown coverage; never treat missing data as zero traffic or verified delivery.
- [ ] Use authenticated access and role separation; keep credentials server-side and protect state-changing requests.

### 3. Traffic player and bounded scenarios

- [ ] Add start, pause, resume, stop, protocol selection, and bounded rates through a dedicated controller and acknowledged worker state.
- [ ] Add lab-only MQTT false data, replay, flood, and restricted-topic controls; add supported DNP3 source/function and bounded flood scenarios.
- [ ] Provide a separately labelled controlled interruption with automatic recovery, cancellation and audit trail.
- [ ] Show scenario state, observed effect, detection, and recovery separately; ensure stop cleans up all active faults.
- [ ] Do not expose arbitrary targets, shell commands, or a Docker socket to the dashboard.

### 4. IDS and Wazuh

- [ ] Display Suricata and Python IDS alerts with rule, severity, evidence, relevant path, timestamps, and sensor health.
- [ ] Add a silence watchdog and distinguish planned pauses from unexpected failures.
- [ ] Correlate using event/session IDs where available; label time-window correlations as approximate.
- [ ] Verify the Wazuh collection path, manager rules, and indexed alert before claiming integration works.
- [ ] Add a read-only, TLS-verified server-side indexer connector; deduplicate local/indexed alerts and indicate Wazuh disconnection or indexing delay.
- [ ] Treat blocking as future, separate enforcement work: the current DNP3 relay logs unauthorized sources but forwards them.

### 5. Acceptance checks

- [ ] Start a session, change rate, and compare measured DNP3/MQTT traffic and receipts.
- [ ] Run one MQTT and one DNP3 scenario; verify independently observed effects and alerts.
- [ ] Interrupt a lab service, observe stale/timeout evidence, and verify recovery.
- [ ] Stop a sensor and disconnect Wazuh; show monitoring gaps without fabricating a healthy or blocked state.
- [ ] Confirm a local alert appears in Wazuh and the new dashboard, with no double counting.
- [ ] Verify existing HMI, Flow console, and read-only remote viewer continue to work; save timestamps and evidence.

## Your manual tasks

These are setup and review tasks, not steps already completed. Work on the new
dashboard can proceed without Wazuh first; Wazuh-specific verification needs a
working Wazuh installation and access.

1. **Start Docker Desktop** with its Linux/WSL 2 engine. From `ics-secure-ids`,
   create `.env` from `.env.example` if needed, then set a unique JWT secret and
   distinct viewer/admin passwords. Keep credentials private.
2. **Start the existing lab** in PowerShell with
   `./scripts/start-demo.ps1 -Build`. Open the three existing URLs and confirm
   the simulated tank changes and the remote viewer accepts your configured login.
   If startup fails, preserve the error and relevant Compose logs for diagnosis.
3. **Prepare Wazuh**, if not already available, on an Ubuntu VM or Linux host.
   Follow `setup-wazuh.md`: make `output/alerts.jsonl` available to its agent,
   merge the supplied agent collection block and manager rules without replacing
   whole configuration files, check for rule-ID conflicts, validate with
   `wazuh-logtest`, and restart the appropriate services.
4. **Verify Wazuh ingestion:** generate a controlled lab alert, search
   `rule.groups: ics_ids` in Wazuh, and record the alert ID and time. A local
   alert alone does not prove indexing.
5. **For the eventual connector**, identify the Wazuh version, reachable indexer
   URL, alert index pattern, trusted CA certificate, and a read-only account.
   Configure these privately when the connector exists; do not paste passwords
   into chat or commit them. If Wazuh is not ready, leave this step pending.
6. **After implementation**, review the separate dashboard in a browser, run
   the acceptance checks above, and confirm the layout and demo flow suit your
   presentation. Choose another dashboard port only if 8092 is already occupied.

No real company network or PLC should be connected to this lab without a separate
deployment and monitoring design. Current evidence and attack controls are for the
isolated simulated environment.

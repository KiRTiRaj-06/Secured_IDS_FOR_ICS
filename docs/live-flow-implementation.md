# Shared process and live attack demonstration

## Implemented path

The tank writes atomic plant-state snapshots to a named Docker volume. The
software outstation reads that state and exposes analog 0 (tank level) and
analog 1 (process sequence). The master polls DNP3 through the relay, adds a
trace ID, and publishes MQTT. The HMI receives both the direct tank reference
and DNP3 result. The DMZ forwards only the DNP3-derived stream to the dashboard.
Analog value and sequence are separate points; correlation is best effort,
not an atomic transaction guarantee. A stable process may have the same value
across many sequences.

The outstation is now isolated on `field-lab`; the relay joins field and OT
networks. The broker and SCADA/HMI remain on `ot-lab`. The gateway bridges OT
and its separate edge network. This is partial zone separation; the Level 4/5
dashboard application still shares the DMZ process.

## Startup

```powershell
.\scripts\start-demo.ps1 -Build
```

This also enables the evidence profile. Bounded rolling captures live in
`output/captures`: DNP3 at the relay, MQTT at the broker, and truncated HTTP
packet headers at the DMZ. Each capture rotates four files at about 5 MB each.
Capture restarts reuse filenames; preserve an evidence copy before restarting.
The HTTP capture intentionally excludes payload; use application receipts for
JSON trace correlation. Open saved captures in Wireshark for protocol evidence.

`output/flow` contains stage-specific JSONL receipts. `/demo` shows the latest
receipt at each stage: MQTT publishing, HMI reception, DMZ reception, and an
authenticated dashboard API response. Sign in and keep the remote dashboard
open to produce the last receipt. These application receipts are not network
packet captures. Different latest traces may reflect different polling times;
the console now also matches the latest publisher trace across recent receipt
files, displaying missing matches as pending. Polling intervals can skip a
particular trace; pending does not prove failure. Matching is limited to the
recent 256 KiB of each receipt file.

The direct soft-PLC MQTT reference remains available for operator controls and
comparison; remote viewing uses the DNP3-derived path. DNP3 and MQTT polling are
continuous from startup. Dashboard HTTP traffic begins when a browser opens it.

## Bounded live attacks

```powershell
.\scripts\run-live-attack.ps1 -Scenario fdi
.\scripts\run-live-attack.ps1 -Scenario replay
.\scripts\run-live-attack.ps1 -Scenario flood
.\scripts\run-live-attack.ps1 -Scenario topic
```

Each command observes the real lab stream first and cancels if it cannot find
it. It injects for approximately 20 seconds (five seconds for flood) and leaves polling running.
False data sets the forwarded value to 125; replay uses a regressing sequence;
flood sends at most 500 repeated telemetry messages; topic publishes 200
messages to `/control/lab-test`. Source identity is deliberately spoofed in
these lab scenarios. The MQTT broker is unauthenticated inside the lab.

| Scenario | Expected effect | Evidence |
| --- | --- | --- |
| fdi | Interleaved abnormal reading, then normal readings after injection ends | OT-RANGE-001, possibly rate/replay rules |
| replay | Regressing sequence mixed with normal polling | OT-REPLAY-001 |
| flood | Higher message/packet volume | OT-FLOOD-001 and possibly SURICATA-9000022 |
| topic | Restricted-topic publish; normal telemetry can continue | SURICATA-9000020 |

Injection alerts include `evidence.attack_run_id` and `evidence.trace_id` in
the detector JSONL. Suricata alerts identify network endpoints/signatures and
must be matched to the capture time interval. A bounded injection is not a
claim of plant hardware compromise or guaranteed network outage.

## Wazuh evidence

Merge the new manager rule 100535 (stalled process sequence) along with the
existing project rules, keeping IDs unique. Verify agent collection of
`output/alerts.jsonl` and the manager configuration. Query:

```text
data.sensor: "python-ids" AND data.rule_id: "OT-RANGE-001"
data.evidence.attack_run_id: "<ID printed by attack command>"
data.sensor: "suricata" AND data.rule_id: "SURICATA-9000020"
```

Rule `OT-STALE-001` reports process sequence stagnation after 10 seconds while
MQTT polling reports continue. It does not cover total sensor/network silence.

## Runtime evidence from this implementation

- Docker builds and shared-process polling ran successfully.
- Outstation level 58.2/process sequence 4 was observed forwarded through the
  master; subsequent readings advanced from the same tank state.
- FDI run `attack-fdi-c9831541` produced actual OT-RANGE-001 alerts and matching
  HMI/DMZ receipts with value 125; polling remained running.
- Local presentation and gateway HTTP regression checks passed.
- Suricata rule compilation had passed after enabling its DNP3 parser.
- Topic run `attack-topic-709e87b1` produced a real SURICATA-9000020 MQTT
  signature alert; saved DNP3/MQTT PCAPs decoded successfully with tcpdump.
- Authenticated live dashboard API returned HTTP 200, read-only telemetry, and
  trace `dnp3-live-c1c33447:11`, recording the Level 4 application receipt.

Controlled DNP3 function requests and API attack launchers have since been
implemented and exercised; inspect `reports/live-runs` for individual results.
Function requests do not establish that a real output operation succeeded.
Every Purdue-zone boundary, public HTTPS, RF/LSTM packet inference, and
end-to-end Wazuh indexing are not claimed verified.

## Display verification

The injection window was extended to 20 seconds so browser polling can observe it.
The console retains the last injected value separately from the current reading.
Run `attack-fdi-bbd9232c` was sampled four times: tank 100, SCADA 125; after
completion SCADA recovered to 100. OT-RANGE-001 alerts retained that attack ID.
The direct tank card is a process reference, not the attacked MQTT report.

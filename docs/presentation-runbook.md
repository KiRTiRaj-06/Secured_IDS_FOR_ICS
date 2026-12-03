# Live Demonstration Runbook

Run from PowerShell in the project directory. This demo uses simulated
equipment and local-only web views.

## Before presenting

1. Copy `.env.example` to `.env` if needed. Set a random `JWT_SECRET` and
   distinct viewer/admin passwords of at least 12 characters.
2. Confirm Docker Desktop is running and the Wazuh agent can read the project's
   `output/alerts.jsonl` on the configured shared path.
3. Start the full lab:

   ```powershell
   docker compose --profile live --profile dnp3-live --profile nids up -d --build
   ```

4. Open the demo console at `http://127.0.0.1:8090/demo`, the operator HMI at
   `http://127.0.0.1:8090/`, and the authenticated remote-view dashboard at
   `http://127.0.0.1:8091/`.

## Suggested presentation (5–8 minutes)

1. Show [`purdue-flow.svg`](purdue-flow.svg). Explain the tank and soft PLC at
   Levels 0/1, broker/HMI/sensor at Level 2, DNP3 polling at Level 3, gateway at
   Level 3.5, and local-only dashboard at Levels 4/5.
2. Show a normal tank reading on the HMI. Toggle the inlet or pump once and
   point out that this control affects only the simulated process.
3. Show the demo console packet animation and the DNP3 analog input. Explain
   that the DNP3 master polls the software outstation and republishes the
   reading as telemetry.
4. Sign into the remote dashboard as the configured viewer. Point out the
   same readings, role label, and read-only path. Admin is also read-only.
5. Explain Point 1: Suricata observes live MQTT and DNP3 traffic, including
   DNP3 function-code signatures; Zeek/ICSNPP also parses offline PCAPs. Run
   `scripts/run-live-attack.ps1 -Scenario dnp3-cold` to show the cold-restart
   request signature. The alert confirms observation, not a successful restart.
6. If the DNP3 profiles are running, demonstrate the allowlist alert with the
   lab-only client. It connects to the relay but sends no DNP3 request:

   ```powershell
   docker compose --profile dnp3-attack run --rm dnp3-rogue-master
   ```

7. In Wazuh Discover, select `wazuh-alerts-*`, set a recent time range, and use
   one query at a time:

   ```text
   rule.groups: ics_ids
   data.sensor: suricata
   data.sensor: "dnp3-tap"
   data.sensor: "it-ot-gateway"
   ```

   Explain that the sensor/gateway writes curated JSONL events, the Wazuh agent
   forwards them, and Wazuh displays/correlates them.

## Optional: DNP3 machine-learning demonstration

After showing a live signature alert, show how the separate DNP3 Random Forest
model classifies previously recorded dataset flows. From PowerShell in the
project directory, set the dataset directory and run:

```powershell
$dnp3 = 'D:\Program_FILes\Minor_Pro_S7\again\ids-ics-project\DNP3_Intrusion_Detection_Dataset_Final\Training_Testing_Balanced_CSV_Files\Custom_DNP3_Parser'
docker compose run --rm -v "${dnp3}:/dataset:ro" detector python -m ics_ids.score_dnp3_flows --input /dataset/Custom_DNP3_Parser_Testing_Balanced.csv --model /models/dnp3-random-forest.joblib --alerts /var/log/ics-ids/alerts.jsonl --limit 100
```

This requires the dataset at that path and the already trained model at
`models/dnp3-random-forest.joblib`. It scores up to 100 CSV rows and writes
alerts for non-NORMAL predictions. In Wazuh Discover, search:

```text
data.sensor: "dnp3-ml" AND data.rule_id: "OT-DNP3-ML-001"
```

Expand a result to explain `data.evidence.predicted_label`,
`data.evidence.confidence`, and `data.evidence.flow_row`. Explain that this is
offline dataset scoring: it does not launch a DNP3 attack or score the live
request above. Together, the live signatures and offline ML show complementary
parts of the hybrid IDS; they are not evidence that both examined one event.

## Claims to keep precise

- All process equipment is simulated; the Purdue levels are a logical mapping
  onto a laptop-based Docker lab.
- The dashboard is bound to loopback and is not accessible remotely over the
  internet. Level 5 is a presentation tier only.
- Live dataset-model scoring of packet captures is not implemented. MQTT/DNP3
  Random Forest models score offline datasets; Suricata supplies live DNP3
  function-code signatures, while Zeek can parse offline PCAPs.
- The NIDS observes traffic and does not block it or send control commands.

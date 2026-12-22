# Secure ICS IDS

The project runs a software-only ICS training lab with a tank simulator, DNP3
outstation, MQTT telemetry, and passive IDS monitoring.

Start with the [implementation plan](docs/completion-plan.md), [current architecture and demonstration](docs/presentation-runbook.md) and [research procedure and measured results](docs/experiments.md). These supersede older HTTP, JWT and plaintext broker instructions.

## Run the live demo

1. Copy `.env.example` to `.env` if needed and set distinct viewer and administrator passwords of at least 12 characters.
2. Run `.\scripts\start-demo.ps1 -Build` from this directory.
3. Trust the exported **public lab CA** in the current Windows user’s trusted root store or in your browser’s local trust profile. The startup script writes it to `.secrets/bridgewatch-demo-ca.crt` and prints the URLs. Verify the certificate comes from this local lab.

| Page | Default URL | Access |
| --- | --- | --- |
| Operator HMI | https://localhost:8090/ | Viewer or operator. Only operators can change the simulated tank. |
| Training plant | https://localhost:8090/plant | Same HMI session. |
| Guided presentation | https://localhost:8090/demo | Same HMI session. |
| BridgeWatch | https://localhost:8092/ | Viewer or administrator. Administrators can record a baseline and capture a packet window. |
| Enterprise viewer | https://localhost:8443/ | Named viewer or administrator, with read-only telemetry through the proxy. |

Use the viewer password for HMI viewer access. HMI operator access uses the
configured administrator password. In BridgeWatch, administrator sessions can
record a PCAP from **Packets** and a baseline from **Traffic comparison**.
BridgeWatch can compare live measurements and
previously recorded scenarios. The secured live profile does not launch traffic
scenarios from the dashboard.

## Live packet models

The `dnp3-live` profile starts `packet-ml` independently of the telemetry detector and Suricata. The two original Random Forest files must be present under `models/` and match the SHA-256 values in `src/live_packet_ml.py`. BridgeWatch shows both counters and decisions under **Live flow → Measurement integrity**. The separate optional tank model has its own `model_source` field.

Run `python scripts/check_live_lab.py --packet-ml` after starting the demo to verify both counters advance. Inspect `output/health/packet-ml/status.json` for input health, label counts, and last scores. Alerts use `OT-DNP3-ML-001` and `OT-MQTT-ML-001` with scenario `live-packet-ml`.

- DNP3 uses the master-facing side of the relay's Linux cooked v2 capture. It scores bidirectional windows of up to 120 seconds every five seconds as data arrives. It handles TCP splits and retransmissions and skips multipart DNP3 transport fragments. Layer length and timing conventions are estimates derived from the training CSV.
- MQTT uses the detector's read-only TLS identity for telemetry PUBLISH messages. Decoded message size and time between deliveries approximate TCP payload size and timing. Connection attempts and other publishers' control packets are outside this subscription.
- These classifiers predict known dataset labels. Ordinary lab publishes frequently score as DoS. The experimental alert policy requires a score of at least 0.90. MQTT DoS and flood labels also require a per-topic, per-asset burst above policy. Other MQTT labels are withheld. DNP3 command labels require a matching function code. Repeated alerts are limited to one per label and source stream per minute. An abstention retains the prediction without raising an incident. Revalidate on labeled lab captures before interpreting scores as evidence of attack.

### Passive DNP3 Isolation Forest

The `dnp3-live` profile also starts `dnp3-passive`. Place the validated
`dnp3-lab-candidate.joblib` from
`output/ml-research/dnp3-15s/model/` under `models/`. The monitor checks its
SHA-256 digest and scores complete, bidirectional 15-second UTC windows from
the existing DNP3 capture. It starts with newly captured traffic and needs a
frame after a window ends to confirm the connection spans the full window.

Inspect `output/health/dnp3-passive/status.json` for the heartbeat, counters,
and latest score. The bounded `scores.jsonl` in that directory records each
window, including scores above the calibrated cutoff. Those flags stay in the
local score log. Suricata, the rule-based detector and the existing packet
classifiers continue to publish through their own alert paths.

### Lab training and comparison

The HMI's authenticated operator sends `set_pump` and `set_inlet` over MQTT on `ot/lab/command`. Normal commands change the simulator state. The outstation exposes snapshots to the DNP3 polling master. The historian publishes that readback over MQTT independently of the direct simulator reference stream.

`collect_packet_baseline` records feature rows from the read-only DNP3 tap and authenticated MQTT subscriber. Use it during an operator-observed normal lab session. It labels data from the session context rather than treating IDS alerts as ground truth. Collect separately during ordinary pump and inlet transitions, steady operation, and reconnection after planned service restarts to cover those operating modes.

`train_lab_packet_models --help` lists the dataset and baseline paths. Run it with the same container image as the live worker. It writes candidate artifacts and `comparison.json` to the selected output directory. The report compares the original classifiers' raw predictions with lab-adapted Random Forest and Isolation Forest results on the same rows. External examples with feature vectors seen in training are excluded from the test. The live portion uses an embargo around the split to account for overlapping flow windows. Review external and live results separately. The external benchmark still shares the source datasets' collection methods and may share capture sessions.

Isolation Forest learns from normal lab samples and flags unusual feature vectors. Its external result measures domain transfer as well as anomalies. Independent normal and labeled abnormal lab sessions are needed to validate operational false alarms and recall before promoting either candidate.

To recover DNP3 training data after reconnects, run `python -m src.dnp3_reference --help`. Use `--across-reconnects` to recover all captured TCP connections between the observed master and relay. Keep readiness runs out of the reference data with `--exclude-runs`. The extractor keeps complete, nonoverlapping two-minute polling windows, and each client port remains a separate session in the lab-only trainer. Export reference windows before tcpdump rotates the capture files.

Run `python scripts/collect_lab_model_runs.py` to record separate operator, planned reconnect, sensor-fault and DNP3 poll-outage sessions in the simulator. The operator check restores both control settings. The sensor fault uses the separate simulator telemetry topic and labels samples from the simulator sequence. Use `evaluate_lab_readiness` with the saved candidates and the resulting run directory. The DNP3 outage report counts scoreable windows, since a packet model cannot classify a missing observation.

## Requirements

- Docker Desktop with the WSL 2 backend on Windows, or Docker Engine and Compose on Linux.
- Git.
- Internet access for the first image and Python dependency download.

The OT Compose network is internal to the lab. The HMI and authenticated
TLS proxies publish loopback-only web ports, so the services are
reachable from this laptop but not the LAN.

## Purdue model overview

The [current architecture](docs/presentation-runbook.md#architecture) maps the simulated equipment, supervisory control, site historian, DMZ gateway and enterprise view. It shows logical roles in the local lab. Suricata observes the relay and the encrypted transport. Zeek/ICSNPP processes archived captures. The detector reads authorized telemetry after decryption. The simulated controller records command outcomes. The enterprise path has no control route.

## Live process and MQTT monitoring

The HTTPS HMI and guided presentation show the live tank, DNP3 readings, and
recent IDS evidence. JavaScript receives a server-side session through an
HTTP-only cookie. The broker uses per-service certificate identities and topic
permissions. Packet captures measure the encrypted MQTT transport and the
application detector validates decrypted telemetry. Captures and receipts
are separate evidence sources.

## Live DNP3 master/outstation lab

The `dnp3-live` profile adds a software outstation, restricted TCP relay, master and historian. A shared observation time and session tie the three pairs of analog points to the direct process reference. The historian publishes committed observations over MQTT with client certificates. No DNP3 port is exposed to the host. The startup script enables per-asset monitoring from detector startup. Manual profile launches use EXPECT_FIELD=1 for the same behavior.

## Live packet map

Sign in to [BridgeWatch](https://localhost:8092/) and select **Live packet map**.
**Grouped by network** labels each observed link with its protocol. **Topology**
shows one node per container, connected by curved links. Both layouts share
the Docker network filter and live packet feed. The Windows demo launcher
starts the collector in WSL.
The collector needs Python 3, a systemd user session, and Docker Desktop
integration enabled in that distribution. To start it independently from PowerShell,
run `.\scripts\start-live-packets.ps1`. Use `-Distribution` to select a different
WSL distribution. On Linux or WSL, `python3 scripts/live_packet_capture.py`
runs it in the foreground using the demo's `capture-dnp3` image.

The collector discovers running Compose containers and observes each distinct
network namespace. It records inter-container unicast at the receiver and
outbound packets destined off the project. A container appears in every Docker
network it joins. Namespace-sharing services appear in the inventory with their
capture point. The collector excludes container-local loopback traffic and
sends only decoded metadata to the dashboard. The recent packet buffer is
bounded, and the map reports gaps if traffic exceeds what the browser can display.

## Generate project evidence

Create a repeatable Markdown and JSON summary of the local alerts and any saved
MQTT/DNP3 model metrics. This is useful for the final report and presentation.

```powershell
docker compose run --rm detector python -m ics_ids.generate_project_report `
  --alerts /var/log/ics-ids/alerts.jsonl `
  --mqtt-metrics /reports/mqtt-model-metrics.json `
  --dnp3-metrics /reports/dnp3-model-metrics.json `
  --output /reports/project-evidence.md `
  --json-output /reports/project-evidence.json
```

The generated files are `reports/project-evidence.md` and
`reports/project-evidence.json`. Missing metric files are reported as unavailable
instead of making the command fail.

## Evaluate controlled experiment runs

Follow [the experiment procedure](docs/experiments.md) for the isolated benign collection, automated manifests, offline evidence reconstruction and reproducible synthetic comparison. The Docker trainer has a writable model directory and no network. Train a candidate without changing the detector's approved model.

```powershell
docker compose --profile tools run --rm --build model-trainer python -m ics_ids.train_model /var/log/ics-ids/events.jsonl --model /models/telemetry-candidate.joblib --metrics /reports/telemetry-comparison.json
```

## DNP3 dataset model

The project includes an offline multiclass DNP3 trainer for the supplied `DNP3_Intrusion_Detection_Dataset_Final` data. It uses the prepared `Custom_DNP3_Parser` train/test split because it includes DNP3-aware features such as request and response function codes, master/slave packet counts, and per-layer traffic summaries.

The baseline algorithm is scikit-learn's `RandomForestClassifier`: 300 decision trees vote on the attack class. This is a supervised learning baseline, not a deep-learning model. It was selected because it works well with tabular numeric features, handles non-linear relationships, supports multiclass labels, and supplies feature-importance values for a defensible explanation. Missing numeric values are replaced with each training column's median. The trainer deliberately excludes flow IDs, addresses, ports, timestamps, and direction identifiers, because these can create misleadingly high accuracy by leaking capture-specific details.

The supplied split is retained for reproducibility. It demonstrates performance against this dataset but is not evidence of performance on a new industrial site or live production traffic.

Run from PowerShell, adjusting the two dataset paths only if you move the source dataset:

```powershell
$dnp3 = 'D:\Program_FILes\Minor_Pro_S7\again\ids-ics-project\DNP3_Intrusion_Detection_Dataset_Final\Training_Testing_Balanced_CSV_Files\Custom_DNP3_Parser'
docker compose run --rm -v "${dnp3}:/dataset:ro" model-trainer python -m ics_ids.train_dnp3_model --train /dataset/Custom_DNP3_Parser_Training_Balanced.csv --test /dataset/Custom_DNP3_Parser_Testing_Balanced.csv --model /models/dnp3-random-forest.joblib --metrics /reports/dnp3-model-metrics.json
Get-Content .\reports\dnp3-model-metrics.json
```

The command reads the source data as read-only. It saves only the trained model under `models/` and reproducibility evidence under `reports/`.

Store offline predictions separately from the live log.

```powershell
docker compose run --rm -v "${dnp3}:/dataset:ro" model-trainer python -m ics_ids.score_dnp3_flows --input /dataset/Custom_DNP3_Parser_Testing_Balanced.csv --model /models/dnp3-random-forest.joblib --alerts /offline/dataset-alerts.jsonl --limit 100
Get-Content .\output\offline\dataset-alerts.jsonl -Tail 5
```

## MQTT dataset model

MQTTset has a separate feature schema, so it is trained as a separate multiclass model. The trainer uses its supplied reduced `train70` and `test30` files, keeps the packet-field schema separate from DNP3, and records the same reproducibility evidence. It uses the same 300-tree Random Forest baseline; MQTT payload and will-message fields are excluded, and infinite/oversized numeric values are treated as missing before median imputation.

```powershell
$mqtt = 'D:\Program_FILes\Minor_Pro_S7\again\ids-ics-project\data\Data\FINAL_CSV'
docker compose run --rm -v "${mqtt}:/dataset:ro" model-trainer python -m ics_ids.train_mqtt_model --train /dataset/train70_reduced.csv --test /dataset/test30_reduced.csv --model /models/mqtt-random-forest.joblib --metrics /reports/mqtt-model-metrics.json
Get-Content .\reports\mqtt-model-metrics.json
```

The scorer uses thresholds derived from validation rows. Classes without a qualifying threshold are withheld. Use offline predictions only for research.

```powershell
docker compose run --rm -v "${mqtt}:/dataset:ro" model-trainer python -m ics_ids.score_mqtt_packets --input /dataset/test30_reduced.csv --model /models/mqtt-random-forest.joblib --alerts /offline/dataset-alerts.jsonl --limit 500
```

## Offline PCAP analysis

Save a PCAP from an authorized lab capture, then run from PowerShell:

```powershell
.\scripts\run-pcap-analysis.ps1 -Pcap .\path\to\capture.pcap -AuthorizedDnp3Sources "172.28.0.10"
```

The script builds a Zeek image with the CISA ICSNPP DNP3 package, runs Zeek and Suricata offline, and normalizes their findings into a timestamped JSONL file under `output/offline/`. The DNP3 source allowlist enables an alert for recognised operational controls, including OPERATE, restart, stop, initialize, and disable-unsolicited commands, from an unapproved source. Supply the IP address visible in `source_h` or `id.orig_h`; without an allowlist, this rule is disabled. Outputs are also retained in timestamped folders in `output/`. On first use, Docker must download the base images and the Zeek package build needs internet access.

Repeated control records from one offline PCAP are grouped into one alert per source, destination, and function code. The alert evidence includes `occurrence_count`, `first_observed`, and `last_observed`, avoiding a dashboard alert flood while preserving the attack volume.

## Wazuh integration templates

- `config/wazuh/agent-localfile.xml` is the agent-side collection block for the curated `alert.json` stream. Adjust its absolute path to the agent's mounted project directory.
- For Wazuh 4.14, merge `config/wazuh/local_rules.xml` into the manager's local rules file, validate with `wazuh-logtest`, and restart the manager. See the [Wazuh setup guide](docs/setup-wazuh.md).
- A Docker volume on Windows is not automatically visible to an Ubuntu Wazuh VM. Use an approved shared folder or forward alerts over a private lab network; do not expose the dashboard or collector publicly.

## Security configuration

See [Security baseline](docs/security-baseline.md) for MQTT identities, evidence retention, and model approval.

The configured broker uses mutual TLS and topic permissions. BridgeWatch can play saved packet timelines locally. The secured dashboard has no traffic injection controls.

## Current detector behavior

- `OT-RANGE-001`: point value outside the configured 0-100% range.
- `OT-RATE-001`: point changes by more than 20 percentage points between messages.
- `OT-REPLAY-001`: sequence number does not increase.
- `OT-FLOOD-001`: more than 10 messages for one point within 2 seconds (configurable with `RATE_LIMIT_MESSAGES` and `RATE_WINDOW_SECONDS`).
- `OT-INTEGRITY-001` records conflicting values for an observation with matching identity. The reference and historian comparisons are separate.
- `OT-DELAYED-001` reports samples with unreliable time or identity. Link loss and recovery are tracked separately per asset.
- `OT-ML-001` requires a compatible, approved model and source. The default remains rules only.
- Alert records go to `output/alerts.jsonl`. BridgeWatch checks for exact event and rule identifiers in recent Wazuh documents.

These thresholds are lab defaults. The [completion plan](docs/completion-plan.md) lists the evidence needed before making performance claims.

## Project files

- `src/dnp3_live_gateway.py` and `src/site_historian.py` implement polling, storage and publication.
- `src/it_ot_gateway.py`: read-only Level 3.5 gateway and authenticated local dashboard.
- `docs/purdue-flow.mmd` contains the current editable diagram.
- `config/ids-policy.json`: point ranges, maximum change, and rate policy.
- `scenarios/`: expected alert behavior for each controlled scenario.
- `src/simulator.py`, `src/evaluate_experiments.py` and `src/export_traces.py` handle run evidence and trace analysis.
- `config/zeek/` and `config/suricata/`: project-specific passive sensor configuration assets.
- `config/wazuh/`: Wazuh agent collection and manager rule templates.

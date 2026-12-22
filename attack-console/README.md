# BridgeWatch Attack Console

From the repository root on Windows, run the standalone launcher in PowerShell.

```powershell
.\scripts\start-attack-console.ps1
```

Open [Attack Console](http://127.0.0.1:8094/). The launcher creates a random password in `.secrets/attack-console-password.txt` on first use. Use the contents of that file to sign in. Only that password file is mounted as a secret. To rotate it, replace the file contents with a dedicated password of 12–256 ASCII characters and recreate the console. Sessions expire after 30 minutes or when the container restarts.

The console runs in the `bridgewatch-attack-console` Compose project. It publishes only on loopback and joins its own `experiment-net` bridge. Docker assigns its IP on creation. The console shows the IPv4 address that served the current request. A visible, signed-in page refreshes that information every five seconds.

## Experiments and live validation

The **Detector validation** tab is the primary workspace. False-data, replay
and message-rate checks publish one signed fixture request over MQTT QoS 1
from the console IP to a dedicated broker on port 1883, on the experiment
bridge. The broker logs the publishing client's connection. A separate
subscriber verifies the signed case and matches the exact client ID with its
broker-observed socket before handing the case to the network-isolated detector
worker. The worker exercises its fixed telemetry fixture and confirms the IDS
rule/event ID in `output/alerts.jsonl`. The console compares the broker's
observed endpoints with its own socket.

The underlying false-data, replay and rate fixtures run inside the detector
worker. The MQTT wire message is a validation request. The resulting alerts
retain `scenario=detector-validation` and
`evidence.validation_transport=mqtt-fixture-request`, so the recorded MQTT
endpoints describe the measured validation request. The independent MQTT test
broker has no host port or plant broker connection. The live plant broker
continues using its separate MQTT/TLS configuration.

The HTTP connectivity diagnostics have been retired from the console. MQTT
and DNP3 validation are directly available on the primary tab. Open
BridgeWatch's Live packet map and select `experiment-net` to view traffic
from the console to the validation broker or connection-only relay.

The previous HTTP runs and finalized analysis reports are preserved. Historical
HTTP services have an archive profile and remain stopped during normal console startup.

For terminal access, run the PowerShell script
`scripts/run-detector-validation.ps1` with `-Scenario all`, or choose an
individual validation name (`fdi`, `replay`, `flood`, `rate-change`,
`delayed`, `integrity`, `dnp3-source`). It starts the isolated services
when needed. The terminal verifies the event ID against the local JSONL stream.
Use `-Scenario audit` to read retained evidence for the other catalogue rules.

## BridgeWatch experiment evidence

In BridgeWatch, select **Experiment evidence** and choose a previously saved
HTTP run. **Export evidence** saves its per-request decisions and comparison
cohort. These records were collected before retirement of the HTTP controls.

The worker joins Suricata HTTP transactions to receipts by the run ID and step from the URI, the TCP endpoints and ports, and the receiver timestamp within one second. It joins signatures by flow ID and transaction ID and checks the endpoints and time. The packet map provides independent capture session, sequence and directional counts for the same connection. Map counts are limited to packets seen in the live feed. Previously expired packet windows remain unavailable.

SID 9000100 confirms visibility. The rules check HTTP method and status. The Isolation Forest uses response length, packet counts and bytes in each direction at the visibility event, and elapsed microseconds from flow start to HTTP observation. A score above 0.5 is an anomaly. The model is specific to HTTP checks on the experiment bridge. The DNP3 and MQTT models have their own feature schemas.

The comparison uses completed runs with four paired decisions and the same baseline digest among the listed reports. Training runs, pre-baseline observations and missing or ambiguous matches are excluded from paired scoring. Agreement alone cannot measure attack recall. The console persists receipts only for successful checks, so failures without receipts are outside this comparison.

### Archived HTTP baseline

The saved baseline is stored in `output/experiment-analysis/baseline.json`.
Finalized reports retain their original results. Raw Suricata records live
in `output/experiment-sensor` and joined reports in `output/experiment-analysis`.
The prior HTTP baseline and research results remain available for review.

## Catalogue and recordings

On Detector validation or under DNP-01, **Check relay source allowlist** opens a single TCP connection
to the dedicated experiment relay on port 20000. The relay uses the existing
allowlist decision and closes the connection with no upstream forwarding or
DNP3 request. The console matches the resulting alert by its four socket
endpoints and timestamp. It displays the exact event ID from alerts.jsonl.
The connection-only relay and MQTT validation broker share the console's experiment bridge.
Keep the main project's alert collector running for alert verification.

The active catalogue contains the ten priority OT cases and eleven additional cases from the project Wazuh rules. Each entry pairs the local IDS rule with its expected manager rule ID. The retired HTTP case remains in the underlying audit catalogue for historical records.

**Validate telemetry detector** is available for false measurements, abrupt changes, replay, message flooding, delayed telemetry and cross-protocol integrity. The live-profile validation worker feeds fixed, labeled samples into the production telemetry callback in an isolated process. It sends the detector's output through the normal collector socket and reads back the matching run, sensor, rule and event ID from `output/alerts.jsonl`. Its container has no network interface to the plant. Validation records carry `scenario=detector-validation` and appear as audit activity in BridgeWatch. Other catalogue entries describe evidence from their respective live sensors.

Run `python scripts/check_catalogue_rules.py` to audit the current and previous JSONL files. The output includes per-rule counts and example event IDs. It checks the sensor and other XML field conditions, including the parent rule. An index document ID from BridgeWatch provides separate evidence of manager ingestion.

The shortlist reflects this lab's coverage. Real-world examples include [false reporting and unauthorized commands at Maroochy Water](https://attack.mitre.org/campaigns/C0020/), [replayed process readings in Stuxnet](https://attack.mitre.org/software/S0603/), and [disrupted field communications during the 2015 Ukraine grid attack](https://attack.mitre.org/campaigns/C0028/). The DNP3 and MQTT entries are local protocol examples of these broader OT behaviors. Each case lists the evidence needed to distinguish suspicious activity from faults or maintenance.

**IDS recordings** reads the existing `reports/live-runs` archive through a read-only mount. Select **Load recording** and use the playback controls to review timestamped findings. The connection validation reads the alert stream through a read-only evidence mount.

Set `ATTACK_CONSOLE_PORT` in the project environment to change the host port. To stop the standalone project, run the following command from the repository root.

```powershell
docker compose -p bridgewatch-attack-console -f compose.attack-console.yaml down
```

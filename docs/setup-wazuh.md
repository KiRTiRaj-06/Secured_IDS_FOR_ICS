# Wazuh Integration

The numbered XML manager rules, `data.*` queries and `wazuh-alerts-*` index
pattern below apply to Wazuh 4.14. The agent collects the curated `alert.json` file.

Install Wazuh all-in-one on an Ubuntu VM or Linux host using the current official Wazuh Quickstart. Use the templates in `config/wazuh` after the server and a sensor-side agent are operating.

1. Make the project's curated alert file available on the Linux sensor as `/var/log/ics-ids/alert.json`. For WSL use the absolute mounted path to `output/alert.json`. Replace an older `alerts.jsonl` input to avoid double ingestion.
2. Merge `config/wazuh/agent-localfile.xml` into the agent configuration's `ossec_config` section.
3. Merge `config/wazuh/local_rules.xml` into the Wazuh manager local rules file, checking that its rule IDs do not conflict with existing local rules.
4. On the manager, run `sudo /var/ossec/bin/wazuh-analysisd -t` to validate the ruleset before restarting.
5. Restart the Wazuh manager and the relevant agent. Validate example JSON through `wazuh-logtest` once the manager is running.
6. In the dashboard, create saved searches for:
   - `rule.groups: ics_ids` for all project events.
   - `data.sensor: python-ids` for process-policy alerts.
   - `data.sensor: "mqtt-ml" OR data.sensor: "dnp3-ml"` for dataset-model results.
   - `data.sensor: suricata` for live MQTT/DNP3 signature observations.
   - `data.sensor: "dnp3-tap"` for the controlled, lab-only unapproved-source scenario.
   - `data.sensor: zeek-icsnpp-dnp3` for offline DNP3 PCAP analysis.
   - `data.sensor: "it-ot-gateway"` for DMZ rate-limit, scraping, and dashboard-authentication events.

The collector receives only curated alerts by default. Keep raw PCAP and full
Zeek/Suricata logs on the sensor for evidence and troubleshooting, then forward
selected summaries after volume and retention needs are measured. The NIDS is
passive: it observes the Docker lab traffic and does not expose OT services to the
host LAN or send control traffic. The authenticated read-only dashboard is
published on `127.0.0.1:8091` and uses credentials from the project `.env`.

## Optional IDS dashboard indexer connection

After confirming Wazuh ingestion above, create a read-only indexer account for
the project's alert indices. Place the public CA certificate in the project's
`output` directory, for example `output/wazuh-ca.pem`. Add the following to the
private `.env` file, adjusting the HTTPS origin and index pattern to match your
installation. The origin must be reachable from the dashboard container and
match the certificate's hostname; `localhost` inside a container refers to that
container, not the Windows host. Do not commit credentials.

```dotenv
WAZUH_INDEXER_URL=https://your-indexer-host:9200
WAZUH_INDEXER_USER=your-read-only-user
WAZUH_INDEXER_PASSWORD=your-private-password
WAZUH_CA_FILE=/var/log/ics-ids/wazuh-ca.pem
WAZUH_ALERT_INDEX=wazuh-alerts-*
```

For a private VM whose existing indexer certificate identifies a loopback
address, set `WAZUH_INDEXER_TLS_NAME` to the certificate's verified name or IP
and `WAZUH_INDEXER_CERT_SHA256` to its verified 64-character SHA-256 fingerprint.
Both values are required together. The connector validates the certificate
chain, this name and the exact certificate before sending HTTP credentials.
Update the fingerprint securely when the indexer certificate is renewed.

Recreate `ids-dashboard` after changing `.env`. The connector validates TLS,
queries up to 50 indexed `ics_ids` alerts from the last 24 hours every 15 seconds,
and records document IDs in `reports/wazuh-confirmations.jsonl`. BridgeWatch matches
both `data.event_id` and `data.rule_id` to the local record. Missing proof can
mean the result window was exceeded or the agent, manager or indexer was offline.
Check agent counters separately. A disconnected agent can drop events.

## Console evidence

The collector appends one compact JSON object per line to both files, with
the same event ID. Each file rotates at 16 MiB with one previous generation.
The first activation starts at the end of the current experiment EVE files.
The checkpoint in `output/health/experiment-router.json` prevents normal restart
replay. Keep the checkpoint with the evidence. ML findings arrive after run
finalization. Their timestamps refer to the measured transaction.

Validate the manager rules 100544 through 100547 with real lines from
`output/alert.json`. Receipt SID 9000100 is an audit event. The next two
signatures indicate HTTP policy violations. OT-HTTP-ML-001 records an anomaly
score above the frozen threshold. Filter on `rule.groups:ics_ids` and
`data.run_id`, then compare document IDs under **Experiment evidence**.
An observed receipt alone does not establish malicious behavior.

## Research snapshot

Run `python scripts/research_report.py` from the project root with ReportLab
installed. The script reads the current baseline and finalized experiment
reports, the retained alert and confirmation streams, and the archived
`reports/docker-comparison-v2.json` telemetry benchmark. A timestamped
`reports/wazuh-input-snapshot.json`, when present, supplies independent
agent counters. Rebuilding the report does not refresh that agent snapshot.
The script writes `reports/BridgeWatch-Research-Report.pdf` and the matching
JSON research data. Signed-in viewers can download the PDF snapshot from
**Experiment evidence**. Use the current event list for later Wazuh matches.

Run `python scripts/check_alert_routing.py` and
`python scripts/check_wazuh_reader.py` to test routing and index matching
without injecting test events into the lab.

## Enterprise access proxy denial

The Caddy route allowlist returns HTTP 403 for requests outside the enterprise viewer surface. That fallback sends a structured event to the collector. The client receives the same X-Request-ID that the proxy records. The alert identifies a denied route. It does not identify an authenticated user or establish malicious intent.

Run scripts/check-enterprise-segmentation.ps1 from PowerShell. It checks guest 401, fresh authorized telemetry, restricted-route 403, IT-to-RTU isolation, and exactly one local alert matching the denied response ID.

On the Wazuh manager, merge rule 100539 from config/wazuh/local_rules.xml into the active manager local rules, after checking the ID is free. Test a fresh complete JSONL denial using /var/ossec/bin/wazuh-logtest and confirm rule 100539. Apply the rule using the manager's normal restart procedure and rerun the check while the WSL agent is connected. In the Wazuh dashboard filter for rule.id:100539 and match data.request_id to the test output. The WSL agent needs its existing JSON localfile input only. If it reports disconnected, check that the manager VM is running and accepts its configured agent TCP connection.

## Console delivery checks

Open the local Attack Console on http://127.0.0.1:8094/ and sign in. Under Detector validation, choose one of the six scenarios in Wazuh delivery check and click **Send test event**. The worker creates one low-severity synthetic record with a unique event ID. It sends no MQTT messages or DNP3 commands. Use the separate detector validation cards for the supported detector checks.

The collector writes the same event to both output/alert.json and output/alerts.jsonl. Configure the agent to follow only one. Local verification checks alert.json. The console displays an event-specific query for Wazuh Dashboard. A local receipt alone cannot prove successful forwarding, rule matching or indexing.

The repository includes optional child rule 100548 in config/wazuh/local_rules.xml under parent 100500. The child requires both scenario=wazuh-demo and synthetic=yes plus an approved DEMO rule ID. Follow the manager validation and deployment procedure above before expecting that rule. Exclude scenario=wazuh-demo from incident totals and automated response policies.

The IDS dashboard checks its configured indexer every 15 seconds and shares just the demo status and up to 100 recent synthetic confirmations with the console. The console distinguishes the generic parent 100500 from the dedicated 100548 match. If the reader is unavailable or misses an event in its latest 50 project alerts, search Wazuh directly using the exact data.event_id shown on screen. Check again refreshes the same event without sending another.

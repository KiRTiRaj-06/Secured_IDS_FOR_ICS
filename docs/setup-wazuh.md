# Wazuh Integration

Install Wazuh all-in-one on an Ubuntu VM or Linux host using the current official Wazuh Quickstart. Use the templates in `config/wazuh` after the server and a sensor-side agent are operating.

1. Make the project's curated alert file available on the Linux sensor as `/var/log/ics-ids/alerts.jsonl`.
2. Merge `config/wazuh/agent-localfile.xml` into the agent configuration's `ossec_config` section.
3. Merge `config/wazuh/local_rules.xml` into the Wazuh manager local rules file, checking that its rule IDs do not conflict with existing local rules.
4. Validate example JSON through `wazuh-logtest` before restarting the manager.
5. Restart the relevant Wazuh agent and manager services using the commands appropriate to the installed version.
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

Recreate `ids-dashboard` after changing `.env`. The connector validates TLS,
queries up to 50 indexed `ics_ids` alerts from the last 24 hours every 15 seconds,
and displays them separately from local alerts. It does not establish that a
particular local alert was indexed, and it does not provide Wazuh agent or
manager health. A disconnected connector leaves local monitoring available.

## Enterprise access proxy denial

The Caddy route allowlist returns HTTP 403 for requests outside the enterprise viewer surface. Only that fallback writes a structured event to the existing Windows output/alerts.jsonl file. The client receives the same X-Request-ID that the proxy records. The alert identifies a denied route. It does not identify an authenticated user or establish malicious intent.

Run scripts/check-enterprise-segmentation.ps1 from PowerShell. It checks guest 401, fresh authorized telemetry, restricted-route 403, IT-to-RTU isolation, and exactly one local alert matching the denied response ID.

On the Wazuh manager, merge rule 100539 from config/wazuh/local_rules.xml into the active manager local rules, after checking the ID is free. Test a fresh complete JSONL denial using /var/ossec/bin/wazuh-logtest and confirm rule 100539. Apply the rule using the manager's normal restart procedure and rerun the check while the WSL agent is connected. In the Wazuh dashboard filter for rule.id:100539 and match data.request_id to the test output. The WSL agent needs its existing JSON localfile input only. If it reports disconnected, check that the manager VM is running and accepts its configured agent TCP connection.

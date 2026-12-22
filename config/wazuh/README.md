# Wazuh Configuration Assets

These templates configure Wazuh 4.14. See the
[Wazuh setup guide](../../docs/setup-wazuh.md) for installation and validation.

`agent-localfile.xml` configures the Linux Wazuh agent to collect the curated `alert.json` stream. Configure only this input. The collector keeps `alerts.jsonl` for existing lab readers.

`local_rules.xml` assigns Wazuh levels and descriptions to project alert IDs. Use `wazuh-logtest` with a representative JSON line before deploying rule changes.

Measured endpoints are now present as `source_ip`, `destination_ip`,
`source_port` and `destination_port` in curated JSON records. Wazuh 4
exposes these under `data.*`.
Missing socket fields remain absent for detector-only or dataset validation.
The agent's address identifies the log collector and may differ from the
recorded endpoints.

Use `python scripts/check_catalogue_rules.py` from the project root to reconcile the console cases with manager rule IDs. Parent sensor rules, model classifications, routine observations, accepted commands and recovery events are accounted for separately. The live relay and offline Zeek classifier use the same local unauthorized-source rule ID. Their sensor fields select different Wazuh rules.

These files are templates. Merge their contents into the corresponding configuration files of the installed Wazuh version; do not replace whole Wazuh configuration files.

Use this repository's manager template as the canonical project rule set. The older workspace-level local_rules.xml repeats rule IDs and should stay separate. The reader checks data.event_id and data.rule_id under the ics_ids group. Keep the CA certificate readable inside the dashboard container, for example under /var/log/ics-ids/health with only the public CA present. Keep private keys outside output. Require a matching local and indexed document for each sensor before claiming ingestion.

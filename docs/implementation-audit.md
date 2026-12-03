# Implementation Audit Against the Project Plan

## Implemented for the laptop demonstration

- **Purdue flow presentation:** a shared SVG diagram, editable Mermaid source,
  local process HMI, DNP3 master/outstation path, and a live demo console that
  shows telemetry and the logical Level 0–5 route.
- **Point 1, passive OT IDS:** Suricata live observation of MQTT at the broker
  and DNP3 traffic at the relay; signature findings are normalized into the
  shared JSONL alert stream. Zeek/ICSNPP deep DNP3 parsing and control-function
  analysis are available for offline PCAPs.
- **Point 2, Level 3.5 gateway:** an MQTT-subscribing, read-only JSON gateway on
  the OT/dashboard network boundary. It has no command route; it applies JWT
  authentication, role checks, API rate/scraping thresholds, and emits security
  alerts.
- **Point 3, secured dashboard:** local-only authenticated viewer/admin access,
  read-only telemetry, Content Security Policy, anti-framing and browser
  security headers, and a logical Level 4/5 display.
- **Additional pipeline:** process-policy scenarios, MQTT/DNP3 offline Random
  Forest baselines, offline Zeek/Suricata PCAP analysis, Wazuh integration, and
  reproducible report/evaluation scripts.

## Important implementation boundaries

- Live DNP3 Suricata detection currently identifies DNP3 traffic at the relay;
  live function-code-specific restart/write/operate signatures are not yet
  implemented. Zeek/ICSNPP control-function inspection is offline PCAP analysis.
- MQTT and DNP3 Random Forest results come from offline dataset scoring. A
  validated feature extractor that maps live packet captures to those training
  schemas is not present. No LSTM/CNN model is implemented.
- Dashboard Levels 4/5 are presentation labels. Both web services bind to
  loopback on the laptop; there is no public remote access.
- The gateway applies request limits per source address in process memory. It
  is a teaching/demo control, not a production gateway or denial-of-service
  defense.
- The demo broker configuration is unauthenticated on an internal lab network.
  Before any broader exposure, implement broker credentials/TLS and review the
  deployment against the security baseline.

## Remaining work for a defensible final report

- Start the live profiles and visually check the HMI, DNP3 values, gateway
  login, read-only dashboard, sensor events, and Wazuh ingestion on the actual
  laptop. This implementation has not been runtime-tested in this work session.
- Run repeated, separately identified benign and scenario sessions; save the
  generated experiment evaluation, model metrics, selected PCAP evidence, and
  dashboard screenshots.
- If the project specifically claims live DNP3 function-code signatures or
  live ML packet scoring, implement and validate those additional pipelines
  before making the claim.

## Deferred research extensions

XGBoost/SHAP comparisons, LSTM/CNN sequence models, production PKI/MQTT
authentication, inline blocking, physical PLCs, public cloud deployment, and
multi-site emulation remain out of scope for this laptop simulation.

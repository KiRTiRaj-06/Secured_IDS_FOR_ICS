# Requirements and presentation review

## Assessment

This review incorporates the live-flow work and saved scenario results through
20 November. The project partially fulfils the requested scope. It supports a coherent local
industrial security demonstration. It does not yet demonstrate a fully
segmented Level 0–5 network, live dataset RF/LSTM detection, or packet capture
proof at each tier.

| Requirement | Evidence in the repository | Verdict |
| --- | --- | --- |
| Running PLC/process | Tank simulator, bounded controls, MQTT telemetry | Implemented simulation |
| PLC → HMI → remote view | HMI and authenticated gateway subscribe to broker; remote view reads JSON | Implemented as broker fan-out, not serial HMI forwarding |
| DNP3 field communications | Software master polls an outstation driven by the shared tank state through a relay | Implemented and previously observed live; current startup needs confirmation |
| Purdue Level 0–5 visibility | Logical tier placement, sequence/timestamp evidence, animated telemetry paths | Partial: logical mapping, not separate networks |
| Packets travelling across every level | Suricata at broker/relay; HMI and gateway receive messages | Partial: no capture/receipt correlation at every level |
| Point 1 signatures | DNP3 function rules, control-topic match, packet volume heuristics | Previously validated and exercised; Wazuh indexing remains unverified |
| Replay/timing protection | Telemetry sequence checks | Partial: generic DNP3 replay/timing absent |
| Hybrid IDS | Rules plus optional telemetry RF; separate offline MQTT/DNP3 RF | Partial: live packet dataset features and LSTM absent |
| Point 2 read-only gateway | MQTT subscription → JSON API; no PLC command endpoint | Implemented local demo |
| Rate and scraping controls | 120/60s rejection; >50/30s alert | Local HTTP regression passed; not volumetric DDoS protection |
| Point 3 dashboard | JWT, roles, login lockout, CSP and X-Frame-Options | Local regression passed; public TLS hosting absent |
| Evidence in Wazuh | JSONL collection template and manager rules | Integration implemented; current end-to-end ingestion unverified |
| Easy presentation | Single console, guided sequence, freshness, security labels and events | Improved; actual browser/full-stack rehearsal pending |

## Plan executed for presentation

1. Make `/demo` the single starting page with links to HMI and remote viewer.
2. Put normal operation first: tank reference and DNP3-derived readings, sequence and
   timestamp evidence, fresh/stale status based on local receipt age.
3. Show actual data paths explicitly. Animate only on a newly observed fresh
   message and distinguish logical animation from captured network traffic.
4. Present Point 1 and Point 2 as the two network security boundaries, with
   dashboard protection as the third application security layer.
5. Keep a six-step presenter guide and the latest local security events on the
   same console. Wazuh remains the evidence destination for correlation.
6. Add a regression check for process-stream isolation, stale telemetry, and
   the presentation page route.

## Plan remaining to fulfil the complete original scope

1. Restart Docker and verify the current live software master, outstation,
   process, HMI, gateway and Wazuh indexing. Preserve fresh independent evidence.
2. Add receipt correlation across the HMI and DMZ using stable source/session/
   sequence identifiers; collect PCAP at defined boundaries if the claim is
   specifically that packets are captured through every tier.
3. Decide whether separate Level 3, DMZ and enterprise networks are part of
   assessment. The current labels represent logical services on one laptop.
4. Build session-aware DNP3 replay/timing detection with benign reconnect and
   sequence-wrap handling, then measure false positives on held-out captures.
5. Implement a live feature pipeline compatible with the training schema and
   evaluate RF/LSTM with independent capture/session splits before claiming
   live hybrid packet ML coverage.
6. Add TLS and a reviewed deployment boundary if real remote viewing is
   required. The current browser demo is intentionally localhost HTTP.

## How to present

Configure `.env`, start Docker Desktop, and run `scripts/start-demo.ps1 -Build`.
Begin at `http://127.0.0.1:8090/demo`. Follow its six guided steps. The DNP3
outstation now reads the shared simulated tank state; polling adds delay. The
direct process reference and DNP3-derived report are separate MQTT streams.

Use `scripts/check_presentation.py` and `scripts/check_gateway.py` for local
HTTP regression evidence. Use the Suricata validation command in
`review-2026-11-16.md` after Docker starts. A passed local HTTP check is not an
end-to-end NIDS or Wazuh validation.

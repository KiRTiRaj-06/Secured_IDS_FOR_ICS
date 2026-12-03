# Architecture and Purdue Data Flow

See [`purdue-flow.svg`](purdue-flow.svg) for the presentation diagram and
[`purdue-flow.mmd`](purdue-flow.mmd) for its editable Mermaid source.

## Demo path

| Purdue tier | Lab component | Data path / purpose |
| --- | --- | --- |
| Level 0 | Simulated tank | Process variable and simulated physical state |
| Level 1 | Soft PLC and DNP3 outstation | Bounded HMI controls; DNP3 analog input for the software master |
| Level 2 | MQTT broker, local HMI, passive NIDS | MQTT telemetry distribution and live packet observation |
| Level 3 | DNP3 master/gateway | Polls the simulated outstation, normalizes its value, publishes telemetry |
| Level 3.5 | IT/OT read-only gateway | Subscribes to telemetry and exposes a read-only JSON API |
| Level 4 | Authenticated dashboard service | Presents authorized telemetry to a viewer or admin role |
| Level 5 | Local analyst browser | Logical remote-view tier, still bound to this laptop |

The soft PLC process publishes MQTT telemetry to Level 2. Separately, the Level
3 DNP3 master polls the Level 1 outstation through the transparent lab tap and
publishes the returned value to MQTT. The local HMI and the Level 3.5 gateway
subscribe to the broker. The gateway sends normalized read-only telemetry to
the dashboard; there is no route from the dashboard back to a command topic or
the DNP3 master.

## Security points

1. **Point 1, OT network sensor (Level 2):** Suricata observes MQTT and DNP3
   traffic in the live Docker lab and emits signature alerts. Zeek with ICSNPP
   parses DNP3 details from offline PCAPs. The live Suricata rules currently
   flag the MQTT command-topic string and DNP3 traffic at the relay; they do not
   yet distinguish live DNP3 function codes such as restart/write/operate.
   Dataset-trained Random Forest scoring is offline and separate from live
   packet capture. No LSTM is implemented.
2. **Point 2, DMZ boundary (Level 3.5):** the `it-ot-gateway` service joins the
   OT and dashboard-side Docker networks. It subscribes to telemetry only,
   offers no write/command route, authenticates with HS256 JWT cookies, checks
   roles, limits API volume, and emits JSONL security events.
3. **Point 3, dashboard (Levels 4/5):** the dashboard requires viewer or admin
   credentials, uses CSP and anti-framing/security headers, and presents only
   read-only telemetry. Compose binds it to `127.0.0.1`; this is not an
   internet-facing deployment.

## Detection and alert flow

```text
Live MQTT/DNP3 traffic -> Suricata -> sensor follower --+
Process-policy and gateway events ---------------------+-> output/alerts.jsonl
Offline dataset scoring and PCAP analysis -------------+       -> Wazuh agent/manager
```

The Python telemetry IDS evaluates process events and optional offline model
results. The passive NIDS observes packets and does not block or change traffic.
Zeek is used for deeper offline PCAP parsing. Wazuh indexes and displays
normalized alerts; it does not perform protocol parsing or model inference.

The Purdue labels communicate intended placement, but most lab services run as
containers on one laptop. The Docker networks provide limited logical
separation, not a validated industrial network architecture.

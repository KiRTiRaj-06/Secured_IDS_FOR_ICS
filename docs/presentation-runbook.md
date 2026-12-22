# BridgeWatch demonstration

Use the [current launch procedure](../README.md#run-the-live-demo) and [experiment protocol](experiments.md). Archive prior evidence before restarting any rotating capture service. The live demo requires Docker Desktop's Linux engine, the local certificates, and distinct viewer and administrator credentials. Sessions are revocable HTTP-only cookies. No JWT secret is needed.

## Five-minute walkthrough

1. **Explain the paths.** A simulated tank, pump and reservoir share an outstation. A polling master writes observations into SQLite. A separate service forwards them over mutually authenticated MQTT. The HMI can operate the simulated tank. The enterprise gateway only receives historian telemetry. The relay enforces access and the detector observes.
2. **Follow a measurement.** Open the operator HMI and BridgeWatch Live flow. Compare the tank, pump and reservoir observation ages and process progress. Show the two comparisons for one trace. The direct reference comes from the same simulator. A common upstream fault can corrupt both paths.
3. **Inspect one finding.** Open Detections. Show the event ID, rule, process sequence, value and timestamp. Explain the difference between an out-of-range observation and conflicting values for the same sample. Missing references remain unavailable. A value change or duplicate does not establish intent.
4. **Show enterprise visibility.** Open the enterprise viewer. Explain sample age versus receipt age. A delayed historian batch belongs to delivery history. The most recent accepted observation remains visible with a warning if it expires. The API records snapshots when polled and may skip traces.
5. **Show passive evidence.** Use Packets to view a local classic PCAP. Play, pause, change speed and reset the timeline. The browser only displays frames. Transport ports provide a service hint. For application metadata, use Look up receipts. Show an archived DNP3 signature as an observation of a request and keep any relay rejection separate.
6. **Show SIEM evidence.** In Live flow, expand Confirmed Wazuh documents. Check one Python and one Suricata event against their local IDs and rule IDs. The reader checks up to 50 recent group documents in 24 hours. No match means unverified. Preserve the indexer document ID and UTC time before rotation. The manager template is [config/wazuh/local_rules.xml](../config/wazuh/local_rules.xml). Filter Discover with `rule.groups: ics_ids` and `data.rule_id`. The older XML outside the repository overlaps these IDs and should stay separate.
7. **Present measured results.** Open [the synthetic comparison](evidence-2026-12-16/results.json). Discuss which observations were missed, how repeated synthetic patterns limit generalization and why a real field session needs independent labeling. Keep the two CSV classifiers separate from the telemetry model.

## Architecture

```mermaid
flowchart LR
  subgraph Plant["Simulated plant"]
    P["Tank, pump and reservoir"]
    O["One DNP3 outstation"]
    P -->|Shared snapshot| O
  end
  subgraph OT["Operations"]
    T["Restricted TCP relay"]
    M["Polling master"]
    H["SQLite historian and publisher"]
    B["Mosquitto 8883"]
    U["Operator HMI"]
    M <-->|field-master| T
    T <-->|field-lab| O
    M -->|Commit| H
    H -->|MQTT with mutual TLS| B
    P -->|Reference| B
    B -->|Telemetry| U
    U -->|Command topic| B
    B -->|Simulated command| P
  end
  subgraph Monitor["Monitoring and investigation"]
    S["Suricata and packet capture"]
    D["Python detector"]
    A["Local JSONL"]
    W["Wazuh agent, manager and indexer"]
    I["BridgeWatch"]
    B -->|Telemetry| D
    H -. Commit receipts .-> D
    T -.-> S
    B -.-> S
    D --> A
    S --> A
    A --> W
    W -. Read only .-> I
    A --> I
    D -. Heartbeat .-> I
  end
  subgraph View["Read-only enterprise path"]
    G["DMZ telemetry gateway"]
    X["HTTPS proxy"]
    V["Local enterprise viewer"]
    B -->|Historian topic only| G
    G --> X --> V
    G -.-> S
  end
```

The levels are logical roles within a local lab. The relay, master and outstation use private field networks. The historian shares a database volume with the master. The browser is outside the OT network. The two direct subscribers are the HMI and the detector, alongside the read-only gateway on its dedicated broker network. Zeek/ICSNPP processes saved captures offline.

For the shared snapshot, paired analog indices 0 through 5 carry the three values and process counters. Indices 6 and 7 carry UTC milliseconds and session ID, using group 30 variation 6. The [pinned library example](https://pypi.org/project/dnp3-python/0.2.3b3/) shows that group with indices 0 through 9. Confirm precision, cache timing and marker consistency on the running lab before claiming measured cross-channel detection.

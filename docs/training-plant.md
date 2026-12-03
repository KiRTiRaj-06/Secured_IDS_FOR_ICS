# Fictional utility-plant PLC training architecture

Implemented 2 December 2026. This is a non-operational cybersecurity teaching
simulation with generic tank and pump equipment. It contains no reactor model,
reactor controls, protection logic, safety-system design or real operating limits.

## Research and design basis

[NIST SP 800-82 Rev. 3, Guide to Operational Technology Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
is the high-level cybersecurity reference. Its discussion of OT monitoring and
network segmentation motivates keeping process views, the telemetry boundary,
and security evidence distinct. The [guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf)
describes passive boundary monitoring using taps/SPAN and defense in depth.
This lab uses a TCP relay and namespace-attached sensors, not a physical TAP.

The three logical PLCs, teaching signals, index allocation, and interface design
below are project-specific choices, not a NIST plant design or compliance claim.
No nuclear instrumentation/control sources or operating parameters are used.

## Implemented inventory

| Logical PLC | Generic role | Signal | DNP3 value / sequence indices |
| --- | --- | --- | --- |
| PLC-T01 | Storage tank | tank_level_pct | 0 / 1 |
| PLC-P01 | Transfer pump teaching model | pump_activity_pct | 2 / 3 |
| PLC-R01 | Utility reservoir teaching model | reservoir_level_pct | 4 / 5 |

All three are logical assets in a shared process simulator, represented by one
software DNP3 outstation. They are **not three independently isolated PLC devices**.
The master reads each pair and republishes separate asset-tagged MQTT events.
All percentage ranges and changes are arbitrary lab values. The extra pump and
reservoir follow bounded teaching cycles; they do not model power generation or
physical flow. The existing HMI pump/inlet controls still affect only the tank
model; the auxiliary pump cycle is independent of the tank's drain-pump switch.

```mermaid
flowchart LR
  T[PLC-T01 storage tank model] --> O[Shared software DNP3 outstation]
  P[PLC-P01 pump activity model] --> O
  R[PLC-R01 reservoir model] --> O
  O <-->|DNP3 read responses| Relay[Lab TCP relay]
  Relay <--> M[Polling master]
  M -->|Asset-tagged MQTT| B[Broker]
  B --> H[Operator training view]
  B --> G[Read-only gateway]
  G -->|Authenticated JSON| C[Company viewer]
  Relay -. observation .-> S[DNP3 Suricata]
  B -. observation .-> Q[MQTT Suricata and telemetry rules]
  S --> I[IDS console]
  Q --> I
```

Direct simulator reference messages also reach the HMI through MQTT. Only the
DNP3-derived stream is forwarded to the company view. The diagram describes
logical roles; it does not establish full Purdue network segmentation.

## Data isolation and compatibility

- `src/training_assets.py` is the shared inventory and lab index mapping.
- Every new event includes `asset_id`, point name and a trace ID.
- Legacy events without asset IDs map to PLC-T01. The existing primary-stream
  HMI and presentation receipts keep their original keys.
- Auxiliary HMI and gateway entries use source-plus-asset keys. Receipts use
  asset-specific filenames, preventing the last PLC from replacing other PLCs.
- Detector sequence/rate history, alert cooldown and incident grouping include
  asset identity. Alerts retain the affected asset ID for investigation.
- The optional original telemetry RF remains restricted to the tank point. Its
  training schema is not treated as validation for new pump/reservoir signals.
- DNP3 value and sequence reads are sequential, not atomic. Shared process,
  outstation and gateway failures can affect every logical asset.
- Asset IDs are lab labels, not cryptographic device identities. The internal
  broker remains unauthenticated; scenario spoofing deliberately demonstrates this.

## Presentation

1. Open `http://127.0.0.1:8090/plant`. Compare the three direct references with
   DNP3-derived readings and inspect each asset's point allocation and trace.
2. Open `http://127.0.0.1:8091/` and sign in with the existing viewer account.
   The company fleet shows all three PLCs. The main tank chart remains PLC-T01;
   the delivery log includes asset IDs.
3. Open `http://127.0.0.1:8092/`. Select a logical PLC and an MQTT scenario,
   enter the admin password, then start the bounded lab demonstration.
4. Inspect the grouped detection and its asset ID. DNP3 request scenarios target
   the shared endpoint regardless of the MQTT asset selector.
5. Observe recovery after the injection ends. Request execution, detection,
   exact identifier matching and Wazuh indexing remain separate statuses.

Rebuild/start using `scripts/start-demo.ps1 -Build`. No new dependencies or
publicly exposed ports are introduced. Existing captures were preserved under
`output/review/pre-training-deployment` before rebuilding.

## Validation and limits

The regression suite contains 18 checks, including unique index allocation,
bounded teaching signals, HMI/gateway asset isolation, separate receipt files,
detector/incident attribution and scenario target allowlisting. One initial run
encountered a Windows loopback reset; a complete rerun passed. Existing HTTP tests
also emit resource warnings; this is not a full production server qualification.

Live verification artifacts are stored under `output/review/training-*` and
individual scenario reports under `reports/live-runs`. Do not substitute unit or
browser checks for measured DNP3 exchange, attack results or Wazuh indexing.

Live verification completed on 2 December: all six direct/forwarded streams were
fresh, three logical PLCs appeared in the company view, and a bounded FDI scenario
launched through the IDS API targeted PLC-P01. Run `demo-fdi-98b18cf2bd95` displayed
125% for that asset, produced an asset-attributed OT-RANGE-001, left the other
two asset readings within range and recovered after injection stopped. Results:
`output/review/training-verification.json`. Wazuh indexing remains unverified.

Remaining work includes independent PLC service isolation if needed, higher-zone
MQTT placement, reliable engine-health readiness gates, per-asset communication
loss detection, repeat-run evaluation and Wazuh verification. Current link-loss
detection is aggregate for the shared DNP3 stream. A new normal baseline is
required because three logical PLCs increase normal traffic volume.

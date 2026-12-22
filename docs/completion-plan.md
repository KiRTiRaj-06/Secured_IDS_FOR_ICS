# BridgeWatch implementation plan

16 December 2026 | Engineering and evaluation plan for the simulated DNP3 and MQTT lab

**Research question.** How much does checking the same measurement across the bridge improve detection of plausible changes, and how many nuisance alarms occur during ordinary polling, delayed delivery and recovery? Evaluate ML as a separate contribution on the same held-out observations. Use the October technical plan for core acceptance and the original proposal for the research extensions.

## Implementation status on 16 December

| Area | In the workspace | Outstanding evidence |
| --- | --- | --- |
| Provenance and availability | Shared source clock, per-asset process and poll sequences, freshness guards, delayed-sample handling and link status | DNP3 precision, clock skew, restart and disconnected-queue observations under the Linux engine |
| Integrity | Direct process and historian comparisons, bounded waiting, per-stage evidence and dashboard status | Repeated labeled sessions with plausible disagreements and matched benign controls |
| Monitoring | TLS volume rule, command outcomes, EVE write recency, event IDs, indexer reconciliation, browser-only frame playback | Browser rehearsal, heartbeat interruption and exact indexed evidence for both sensors |
| Evaluation | Historical reconstruction, per-event labeling, shared features, [reproducible comparison](experiments.md), trace export and decision journal | One hour or more of benign coverage, repeatable runs and a labeled field model approved for the deployment runtime |
| Research | Two offline candidates, MQTT abstention results and a synthetic evidence bundle | Independent data, uncertainty estimates, recovery observations and optional sequence model and SHAP comparisons |

**Next integration milestone.** With the Linux Docker engine available, archive rotating evidence, rebuild the coordinated services and follow the [presentation runbook](presentation-runbook.md). Record at least three clean sessions with distinct process and master IDs. Confirm source timestamps, per-asset comparisons and UTC observation ages. Check delayed delivery and restart behavior before measuring scenario outcomes. Confirm Wazuh indexing with event IDs. Preserve unsuccessful observations in the final report.

## Delivery sequence

| Stage | Work and dependencies | Completion evidence |
| --- | --- | --- |
| 1. Establish evidence | Preserve existing PCAPs, archived runs and JSONL. Record new runs separately. Count malformed lines with byte offsets and hashes. Require one run identifier and a known scenario definition. | Reproducible summaries identify exclusions, missing evidence and failed runs. No previous alert can count for a different experiment. |
| 2. Fix observation identity | Carry process session, sequence and observation time from the simulator through the outstation and master. Bracket sequential DNP3 reads with a changing snapshot marker. Track per-asset progress, separate receipt and observation ages, and expire stale state. | During a restart or a delayed batch, historical readings remain available as history. A current reading never regresses. A missing asset is reported even if the other two continue. |
| 3. Detect cross-channel discrepancies | Compare direct process references to DNP3-derived reports by session, asset, point and sample. Compare committed historian receipts to MQTT by trace ID. Bound memory and wait for delayed references. Distinguish mismatched, matched, pending, unavailable and stale evidence. | A plausible 62 versus 68 percent disagreement raises a finding with both values and stage. A missing observation or polling delay cannot establish tampering. |
| 4. Restore visibility | Keep MQTT client certificates, permission boundaries and the read-only enterprise route. Capture transport on 8883 and inspect authorized telemetry in the subscriber. Separate checksum diagnostics, ordinary command audit and visibility from incident counts. Reconcile app and network evidence in BridgeWatch. | Transport, per-asset freshness, trace status, diagnostics and indexing state are independently observable. A stopped sensor cannot be certified by an old log. |
| 5. Repair research pipeline | Label individual events. Keep warm-up, change and recovery distinct. Share timing, sequence conventions and policy between training and inference. Split by complete sessions stratified by scenario. Save threshold, schema, versions, model digest and held-out IDs. | Rules, Random Forest and combined predictions use identical held-out rows. No labels, session IDs or scenario flags enter the feature vector. Model remains optional and emits explainable evidence. |
| 6. Rehearse controlled evidence | Collect benign, reconnect, delay, replay, false-data, flood and command-policy cases. Use authenticated synthetic telemetry and archived DNP3 evidence. Keep the field relay restricted. Document whether a source was rejected or a function was observed. Preserve run metadata, captures, failures and recovery. | At least three independent sessions per case for the first demonstration, then more held-out sessions for claims. No silent substitution of historical results for current observations. |
| 7. Verify SIEM | Preserve event IDs through JSONL, manager rules and indexer. Join local and indexed records exactly. Record agent and indexer outages, timestamps and missing matches. Reconcile competing XML templates. | One fresh Python and one Suricata record each match the indexed rule and ID. A disconnected indexer leaves evidence unconfirmed. |
| 8. Deliver research | Compare per-class precision, recall, F1, confusion matrices, false alerts per benign hour and per run, median and p95 onset-to-finding time, missing data and recovery. Analyze false positives by scenario. Update architecture, presentation and evidence bundle. | A clean checkout reproduces the documented pipeline with sanitized inputs. Each result includes policy, version, source, sample counts and exclusions. |

## Experiment design

- Freeze policy, code revision and data split before scoring. Preserve distinct run, attack, process and trace IDs, UTC start, first anomalous observation, end, recovery, asset, point, artifact digest and capture point. Hold out entire runs and keep repeated copies in one group.
- Separate transport anomalies from process discrepancies. Use normal operator transitions, repeated values, restart, queue recovery and missing samples as controls. Compare independent timestamps only with documented clock uncertainty. A duplicate alone does not establish hostile replay.
- Score event decisions before notification suppression. Count analyst notifications separately. A missed detection has no latency. Report failed executions separately from misses. Avoid converting row-level false positives into an hourly rate.
- For a DNP3 control observation require the matching function signature before counting it. A source alert alone can satisfy only a source-policy experiment. Keep offline CSV predictions separate from live sensor findings.
- For the original deep-learning extension, collect time-ordered labeled sequences, fit normalization on training sessions only and compare a sequence model and SHAP explanations against the fixed baseline. Require a measured advantage or document a negative result. Evaluate MQTT flood precision on validation data before selecting any threshold. Do not tune on the supplied test split.
- The process reference and outstation share a simulator. This design checks consistency across stages. A compromise before both sources diverge can evade the comparison. The relay enforces access inline, while the IDS observes. The enterprise tier is a local simulation.

## Rollout and rollback

Keep the existing raw evidence and database. Deploy the simulator, outstation, master, historian, subscribers and interfaces as one compatible release. Old rows without source metadata are historical or unknown. Keep the previous images and model digest until a rehearsal completes. Disable the model by removing the configured digest and recreating only the detector. Archive evidence before changing rotating capture services. Keep live command controls restricted to the existing operator HMI. Traffic playback for research belongs in offline analysis, with independent start, pause and rate controls where required.

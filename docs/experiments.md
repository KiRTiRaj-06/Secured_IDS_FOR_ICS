# Experiment and evidence procedure

## Reproduce the historical comparison

The [review bundle](evidence-2026-12-16/results.json) records the policy, input digest, exact run groups, reset assumptions and scikit-learn version. The companion synthetic JSONL contains only simulator readings. There are no credentials, raw packet captures or live alert logs in the bundle. From the repository root in an environment with the Python dependencies installed, run

```powershell
python -m src.train_model docs/evidence-2026-12-16/synthetic.jsonl --model models/reproduction.joblib --metrics reports/reproduction.json
```

The recorded run used scikit-learn 1.9.1. Docker pins 1.6.1. Rebuild and evaluate a separate candidate with the deployment environment. Binary artifacts are trusted local inputs only. An approved digest is required before deserialization. The source, point, policy, class order, features and library version must match. A synthetic tank model is restricted to the simulated-outstation topic.

| Decision | Normal correctly accepted | Normal flagged | Anomalies detected | Anomalies missed | Anomaly F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rules | 29 | 0 | 125 | 10 | 0.962 |
| Random Forest | 29 | 0 | 134 | 1 | 0.996 |
| Either | 29 | 0 | 134 | 1 | 0.996 |

These are 164 rows from five held-out IDs, with 626 rows from 13 other IDs used for training. Event-time features and decisions precede notification suppression. Legacy labels were inferred from the simulator. The first four false-data samples and first replay sample are normal. The flood interval starts at the first message. IDs with restarts remain in one split. Similar patterns repeat across runs. This comparison omits the availability and integrity checks.

An independent MQTTset experiment used 197,820 fit rows and 33,826 validation rows. Equal feature vectors stayed together for that split. Thresholds required at least 20 validation predictions and 90% validation precision. On the supplied 99,290 rows, 61,192 feature vectors also appeared during fitting. Flood precision moved from 2.67% to 8.19% and recall fell from 83.15% to 75%. The classifier abstained on 22,232 rows across all classes. This result rules out using its flood labels for live triage.

## Collect new evidence

Run the secured demo using the [README](../README.md). The simulation service now reserves a unique run ID, writes the initial manifest and finalizes it on shutdown. Leave RUN_ID blank and set LAB_REVISION to the source revision used. Do not pre-create the same ID with the old manual manifest utility. Publisher records show attempts. Compare them with subscriber and sensor evidence independently.

```powershell
docker compose --profile sim run --rm -e SCENARIO=benign -e MAX_MESSAGES=80 simulator
python -m src.evaluate_experiments
python -m src.generate_project_report
```

The detector writes a bounded decision journal at output/health/detector/decisions.jsonl with one prior segment. It records point rule decisions before suppression, model score and threshold when eligible, time quality and UTC decision epoch. Compare asynchronous integrity and availability findings separately using the matched trace and asset. Record any write errors shown in BridgeWatch. An incomplete journal cannot establish a true negative.

Use explicit event labels to align this journal. A model-free run returns no paired scores. Duplicate, missing and ineligible decisions remain separate. For rotated evidence include both decision files after --decisions in chronological order. Omit unlabelled legacy rows from the event input.

```powershell
python -m src.evaluate_decisions --events data/processed/labeled-events.jsonl --decisions output/health/detector/decisions.jsonl --output reports/decision-results.json
```

The separate comparisons.jsonl journal records finished matches, mismatches and unavailable comparisons. Pass --comparisons output/health/detector/comparisons.jsonl to evaluate_decisions with a fully labeled field trace file. The integrity study requires matching run, asset, trace, process identity and detector value, with both comparisons resolved. The observed value may differ from the historian origin. Inspect extra_true_positives and extra_false_positives against the same point-rule baseline. Missing evidence is counted separately.

Archive the matching manifests, output/events.jsonl, output/alerts.jsonl including rotated segments, output/flow/live, captures and UTC clock uncertainty together per collection. The evaluator reads a single events file and alerts file per invocation. Use immutable, chronological copies with deduplicated event IDs. Keep scenarios, policy and revision fixed between arms. An absent input is an error. Malformed records in a report are excluded with line number, byte offset and hash in JSON. Training stops on malformed input.

To analyze only the historical simulator archive use the following command on a frozen copy. A group with timestamp gaps above five seconds or a sequence restart is ambiguous. Historical runs outside the retained alert period are excluded. The earliest and latest alert cannot prove uninterrupted coverage. The reviewed archive had six ambiguous IDs, five outside the retained period and seven eligible groups. One benign run covered 49.232 seconds. Only four groups had measurable onset-to-expected-alert intervals. These intervals include clock uncertainty. Avoid claims about hourly rates or live latency from this archive.

```powershell
python -m src.evaluate_experiments --historical --output reports/archived-runs.md --json-output reports/archived-runs.json
python -m src.demo_report --runs reports/live-runs --output reports/archived-scenarios.md
```

## Pair field observations

Supply the master run ID from a receipt and a new output path. The exporter reads application receipts only. The reviewed session supplied 6,690 traces across the first four stages, including 6,571 also observed by the API. Legacy process metadata could not establish a direct reference match. All historical labels remain unknown.

```powershell
python -m src.export_traces --run-id dnp3-live-0005febe --output reports/reconstructed-0005febe.jsonl
```

For a new session, provide independent JSONL rows with trace_id and integer label using --labels. Add --scenario and --training to produce a separate timely, consistent tank subset. The full export retains conflicts and missing stages. This subset cannot measure cross-channel discrepancy detection. Use the full labeled export for that study. Treat HMI arrival as a delivery proxy and capture the detector's actual timestamps for latency claims. Keep each process session in one partition, including restarts of the polling master. Never infer labels from alerts.

See [completion criteria](completion-plan.md) for the remaining experiments, including repeated controls, sensor coverage, Wazuh confirmation and the model comparison on independently labeled field observations.

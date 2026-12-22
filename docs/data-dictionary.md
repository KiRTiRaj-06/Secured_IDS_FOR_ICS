# Dataset Data Dictionary

| Field | Source | Meaning |
|---|---|---|
| `run_id` | Simulator or gateway | New simulator session or polling master run. Historical IDs may contain restarts. All rows from a run stay in one split. |
| `scenario` | Scenario manifest | `benign`, `fdi`, `replay`, or `flood` for synthetic telemetry. |
| `timestamp` | Publisher | UTC time at event production. |
| `point` | Gateway/simulator | Stable process-point name. |
| `value` | Gateway/simulator | Point measurement in the point's declared unit. |
| `sequence` | Gateway/simulator | Monotonic sequence expected to increase for a point within a run. |
| `value_delta` | Dataset builder | Difference from the previous point value in the same run. |
| `sequence_delta` | Dataset builder | Difference from the accepted sequence high-water mark. |
| `elapsed_seconds` | Detector and trainer | Time since the latest accepted publisher timestamp. |
| `window_count` | Detector and trainer | Count within the configured time window, capped at the threshold plus one. |
| `label` | Ground truth | Event label 0 for normal, 1 for anomalous and null for unverified. Never a model input. |
| `sample_time` | Outstation | Process sample time in UTC, carried in milliseconds. |
| `process_session`, `process_sequence` | Process | Session and sample identity shared by the field points. |
| `trace_id` | Master | One poll of one asset, shared downstream. |
| `event_id` | Alert writer | Unique identifier used with the local rule ID to look up an indexed event. |

Raw PCAPs, Zeek logs, Suricata EVE files, and alert JSONL are evidence records. They must retain their run ID and timestamps but are not merged by row with a model dataset until the alignment method is documented.

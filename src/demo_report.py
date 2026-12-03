"""Summarize measured scenario results without claiming Wazuh indexing."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runs', type=Path, default=Path('/reports/live-runs'))
    parser.add_argument('--output', type=Path, default=Path('/reports/live-demo-results.md'))
    args = parser.parse_args()
    rows = [json.loads(p.read_text(encoding='utf-8')) for p in sorted(args.runs.glob('*.json'))]
    lines = ['# Measured live demonstration results', '',
        'Local detections below are separate from Wazuh indexing. Failed and',
        'undetected runs are retained. Request signatures do not prove command execution.', '',
        '| Run | Scenario | Execution | Local alert | Observed rules | Wazuh indexed |',
        '| --- | --- | --- | --- | --- | --- |']
    for row in rows:
        primary = row.get('primary_rule')
        if not primary and row['scenario'].startswith('dnp3-'):
            primary = next((rule for rule in row.get('expected_rules', []) if rule.startswith('SURICATA-')), None)
        detected = primary in row.get('observed_rules', []) if primary else row.get('local_detection', False)
        lines.append('| ' + ' | '.join(str(value).replace('|', '/') for value in (
            row['run_id'], row['scenario'], row['status'], detected,
            ', '.join(row.get('observed_rules', [])), row.get('wazuh_indexed', 'unverified'))) + ' |')
    lines += ['', 'Inspect the individual JSON files in live-runs for timestamps,',
              'HTTP status counts, findings, and correlation limitations. API tests share',
              'per-IP limits: wait at least 65 seconds between rate and login scenarios.',
              'Packet captures rotate; copy evidence before restarting capture services.']
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(f'Saved {len(rows)} scenario results to {args.output}')


if __name__ == '__main__':
    main()

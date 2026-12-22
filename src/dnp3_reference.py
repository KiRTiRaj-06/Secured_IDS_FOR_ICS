"""Extract nonoverlapping routine DNP3 windows from rolling lab captures."""
import json
from pathlib import Path

from .dnp3_capture import Flow, capture_records, segment
from .packet_features import dnp3_features


def packet_windows(folder: Path, connection, before, *, across_reconnects=False, window_seconds=120):
    """Reassemble each side of a connection before assigning frames to UTC buckets."""
    flows = {}
    slots = {}
    width = window_seconds * 1_000_000
    bounds = {}
    limit = int(before * 1_000_000)
    for path in sorted(folder.glob("dnp3.pcap[0-9]"), key=lambda item: item.stat().st_mtime_ns):
        for at, packet in capture_records(path, {}, 0):
            if at >= limit:
                break
            item = segment(packet)
            if not item:
                continue
            key, *segment_fields = item
            same_pair = (key[0], key[2]) == (connection[0], connection[2])
            if not (same_pair if across_reconnects else key == connection):
                continue
            if key not in flows:
                flows[key] = Flow()
            flow = flows[key]
            flow.receive(at, *segment_fields)
            while flow.frames:
                frame = flow.frames.popleft()
                slots.setdefault((frame[0] // width, key), []).append(frame)
                bounds.setdefault(key, [frame[0], frame[0]])[1] = frame[0]
    for (slot, key), frames in sorted(slots.items()):
        # Require evidence that the connection spanned the entire bucket.
        if bounds[key][0] > slot * width or bounds[key][1] < (slot + 1) * width:
            continue
        if len({row[1] for row in frames}) < 2 or frames[-1][0] <= frames[0][0]:
            continue
        yield slot * window_seconds, key, frames


def reference_rows(folder: Path, connection, before, *, across_reconnects=False, excluded=(),
                   window_seconds=120, since=0):
    windows = packet_windows(folder, connection, before, across_reconnects=across_reconnects,
                             window_seconds=window_seconds)
    for first, key, frames in windows:
        last = first + window_seconds
        if first < since or any(first < end and last > start for start, end in excluded):
            continue
        if any(function not in ((0, 1) if master else (129, 130)) or trouble
               for _, master, _, function, trouble in frames):
            continue
        session = f"rolling-reference-port-{key[1]}" if across_reconnects else "rolling-reference"
        yield {"features": dnp3_features(frames), "observed_at": last, "window_seconds": window_seconds,
               "label": "normal", "protocol": "dnp3", "session": session}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, required=True)
    parser.add_argument("--status", type=Path, required=True)
    boundary = parser.add_mutually_exclusive_group(required=True)
    boundary.add_argument("--baseline", type=Path)
    boundary.add_argument("--until", type=float, help="Exclusive capture end, Unix seconds")
    parser.add_argument("--since", type=float, default=0, help="Inclusive window start, Unix seconds")
    parser.add_argument("--window-seconds", type=int, choices=(15, 30, 60, 120), default=120)
    parser.add_argument("--across-reconnects", action="store_true")
    parser.add_argument("--exclude-runs", nargs="*", type=Path, default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    evidence = json.loads(args.status.read_text())["dnp3"]["observation"]
    key = evidence["source"], evidence["source_port"], evidence["destination"]
    before = args.until
    if args.baseline:
        before = min(json.loads(line)["observed_at"] for line in args.baseline.read_text().splitlines()) - 120
    excluded = []
    for folder in args.exclude_runs:
        for capture in folder.glob("*.jsonl"):
            timestamps = [json.loads(line)["observed_at"]
                          for line in capture.read_text(encoding="utf8").splitlines()]
            if timestamps:
                excluded.append((min(timestamps) - 120, max(timestamps) + 120))
    rows = list(reference_rows(args.captures, key, before, since=args.since, window_seconds=args.window_seconds,
                               across_reconnects=args.across_reconnects, excluded=excluded))
    if not rows:
        parser.error("No complete polling windows found. Check capture times, endpoints and exclusions.")
    with args.output.open("x", encoding="utf8") as stream:
        for row in rows:
            stream.write(json.dumps(row) + "\n")
    print(f"Reference windows: {len(rows)}")
    print(f"Decoded frames: {sum(row['features']['TotPktsInFlow'] for row in rows)}")


if __name__ == "__main__":
    main()

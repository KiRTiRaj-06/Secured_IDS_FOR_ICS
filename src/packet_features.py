"""Live equivalents of the MQTTset and Custom_DNP3_Parser columns."""
from collections import Counter
from itertools import pairwise
from statistics import mean, stdev, variance


def mqtt_publish(message, delta):
    # MQTT 3.1.1 PUBLISH as delivered by the broker after TLS termination.
    remaining = 2 + len(message.topic.encode()) + (2 if message.qos else 0) + len(message.payload)
    length_bytes = max(1, (remaining.bit_length() + 6) // 7)
    return {
        "tcp.time_delta": delta, "tcp.len": 1 + length_bytes + remaining,
        "mqtt.conack.val": 0, "mqtt.conflag.cleansess": 0, "mqtt.conflag.passwd": 0,
        "mqtt.conflag.uname": 0, "mqtt.dupflag": int(message.dup), "mqtt.kalive": 0,
        "mqtt.len": remaining, "mqtt.msgid": message.mid if message.qos else 0,
        "mqtt.msgtype": 3, "mqtt.proto_len": 0, "mqtt.qos": message.qos,
        "mqtt.retain": int(message.retain), "mqtt.ver": 0,
    }


def statistics(values):
    if not values:
        return dict(MEAN=0, STD=0, MAX=0, MIN=0)
    return dict(MEAN=mean(values), STD=stdev(values) if len(values) > 1 else -1,
                MAX=max(values), MIN=min(values))


def dnp3_features(frames):
    # Each frame contains capture time (microseconds), direction, link payload
    # length including block CRCs, application function and device trouble bit.
    first = frames[0][1]
    duration = frames[-1][0] - frames[0][0]
    seconds = duration / 1_000_000
    result = {"duration": duration, "TotPktsInFlow": len(frames),
              "FlowPkts/sec": len(frames) / seconds,
              "deviceTroubleFragments": sum(row[4] for row in frames)}
    lengths = {layer: [] for layer in ("DL", "TR", "APP")}

    def add_stats(prefix, values):
        for name, number in statistics(values).items():
            result[prefix + name] = number

    for direction, master in (("fwd", first), ("bwd", not first)):
        rows = [row for row in frames if row[1] == master]
        count = len(rows)
        title = direction.capitalize()
        result["Total" + title + "Pkts"] = count
        result[direction + "Pkts/sec"] = count / seconds
        result["pktsFrom" + ("MASTER" if master else "SLAVE")] = count
        functions = Counter(row[3] for row in rows)
        result["mostCommon" + ("REQ" if master else "RESP") + "_FUNC_CODE"] = functions.most_common(1)[0][0]
        gaps = [b[0] - a[0] for a, b in pairwise(rows)]
        result["Total" + title + "IAT"] = sum(gaps)
        add_stats(direction + "IAT_", gaps)
        app_header = 2 if master else 4
        for layer, header, offset in (("DL", 10, 0), ("TR", 1, 1), ("APP", app_header, 1 + app_header)):
            sizes = [row[2] - offset for row in rows]
            lengths[layer].extend(sizes)
            result["TotLen" + direction + layer] = sum(sizes)
            result[layer + direction + "HdrLen"] = count * header
            add_stats(layer + direction + "PktLen", sizes)

    for layer, sizes in lengths.items():
        result[layer + "flowBytes/sec"] = sum(sizes) / seconds
        add_stats(layer + "pktLen", sizes)
        result[layer + "pktLenVAR"] = variance(sizes)

    gaps = [b[0] - a[0] for a, b in pairwise(frames)]
    add_stats("FlowIAT_", gaps)
    active, idle = [], []
    start = frames[0][0]
    for left, right in pairwise(frames):
        gap = right[0] - left[0]
        if gap > 5_000_000:
            active.append(left[0] - start)
            idle.append(gap)
            start = right[0]
    add_stats("Active", active)
    add_stats("Idle", idle)
    return result

"""Generate the BridgeWatch PDF and machine-readable research snapshot. Requires reportlab."""
import hashlib
import json
import random
import re
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.experiment_alerts import correlate, OBSERVED, ML_RULE

OUT = ROOT / "output"
ANALYSIS = OUT / "experiment-analysis"
REPORTS = ROOT / "reports"
BASE = REPORTS / "BridgeWatch-Research-Report"


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y  %H:%M:%S")


def percent(x):
    return f"{100*x:.1f}%"


def metrics(matrix):
    (tn, fp), (fn, tp) = matrix
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, precision=tp/(tp+fp), recall=tp/(tp+fn),
                f1=2*tp/(2*tp+fp+fn), accuracy=(tp+tn)/(tp+tn+fp+fn))


def collect():
    baseline = ANALYSIS / "baseline.json"
    sha = digest(baseline)
    runs, excluded = [], {}
    for path in ANALYSIS.glob("*.json"):
        if not re.fullmatch("[0-9a-f]{32}", path.stem):
            continue
        r = read(path)
        reason = r["exclusion"]
        if reason:
            excluded[path.stem] = reason
            continue
        if not r.get("finalized") or r["status"] != "completed":
            reason = "Unfinished"
        elif (r.get("model") or {}).get("sha256") != sha:
            reason = "Other baseline"
        elif len(r["receipts"]) != 4 or r["summary"]["paired"] != 4:
            reason = "Incomplete pairing"
        if reason:
            excluded[path.stem] = reason
            continue
        if r["id"] != path.stem or r["id"] in r["model"]["ids"] or r["started"] <= r["model"]["cutoff"]:
            raise ValueError("Invalid evaluation partition")
        for x in r["receipts"]:
            if (x["experiment_id"] != r["id"] or x["source"] != r["console_ip"]
                    or type(x["rule"]) is not bool or x["ml"] is not (x["score"] > r["model"]["threshold"])):
                raise ValueError("Invalid paired evidence")
        if any(sum(x[key] for x in r["receipts"]) != r["summary"][key+"_flags"] for key in ("rule", "ml")):
            raise ValueError("Summary disagrees with underlying receipts")
        runs.append(r)
    runs.sort(key=lambda r: r["started"])
    if not runs:
        raise ValueError("No eligible finalized HTTP checks")
    rows = [x for r in runs for x in r["receipts"]]
    events = correlate(OUT / "alert.json", REPORTS / "wazuh-confirmations.jsonl", [r["id"] for r in runs])
    rng = random.Random(42)
    rates = [r["summary"]["ml_flags"]/4 for r in runs]
    samples = sorted(sum(rng.choices(rates, k=len(rates)))/len(rates) for _ in range(10000))
    hist = REPORTS / "docker-comparison-v2.json"
    bench = read(hist)
    if set(bench["train_run_ids"]) & set(bench["test_run_ids"]) or bench["confusion_order"] != ["normal", "anomaly"]:
        raise ValueError("Invalid benchmark partition or class order")
    scores = {k: metrics(v["confusion_matrix"]) for k, v in bench["comparisons"].items()}
    snap = REPORTS / "wazuh-input-snapshot.json"
    return dict(generated=time.time(), runs=runs, excluded=excluded, events=events,
                alert_input=read(snap) if snap.exists() else None,
                paired=len(rows), rule=sum(x["rule"] for x in rows), ml=sum(x["ml"] for x in rows),
                agree=sum(x["ml"] == x["rule"] for x in rows), bootstrap=[samples[249], samples[9749]],
                sensitivity={str(t):sum(x["score"] > t for x in rows) for t in (.45, .5, .55, .6, .65, .7)},
                benchmark=bench, metrics=scores, benchmark_sha256=digest(hist))


INK, BLUE, TEAL, GOLD, PALE, GREY = "#102D42", "#245B89", "#05776C", "#B34F1A", "#EBF2F5", "#475F70"
REG, BOLD, MONO = "Helvetica", "Helvetica-Bold", "Courier"


class Page:
    def __init__(self, pdf, title, section, timestamp):
        self.c = pdf
        self.box(0, 0, 600, 9, TEAL)
        self.text(42, 40, "BRIDGEWATCH    /    OT + IT     RESEARCH", 10, TEAL, BOLD)
        self.text(558, 40, section.upper(), 9, GREY, BOLD, True)
        self.text(42, 89, title, 25, INK, BOLD)
        self.box(42, 796, 516, 1, PALE)
        self.text(42, 816, "EVIDENCE SNAPSHOT     " + utc(timestamp) + " UTC", 8, GREY, BOLD)
        self.text(558, 816, f"BW    /    {pdf.getPageNumber():02d}", 9, TEAL, BOLD, True)

    def box(self, x, y, w, h, color):
        self.c.setFillColor(HexColor(color))
        self.c.rect(x, 840-y-h, w, h, fill=1, stroke=0)

    def text(self, x, y, s, size=11, color=INK, font=REG, right=False):
        self.c.setFillColor(HexColor(color))
        self.c.setFont(font, size)
        (self.c.drawRightString if right else self.c.drawString)(x, 840-y, str(s))

    def para(self, y, s, size=11, color=GREY):
        for line in simpleSplit(s, REG, size, 516):
            self.text(42, y, line, size, color)
            y += size*1.42
        return y

    def head(self, y, s):
        self.text(42, y, s, 14, INK, BOLD)

    def table(self, y, xs, header, data, height=25, size=10):
        for i, row in enumerate([header] + data):
            self.box(42, y, 516, height-1, INK if not i else PALE if i % 2 else "#F7F9FA")
            for x, s in zip(xs, row):
                self.text(x, y+height*.5+size*.34, s, size, "#FFFFFF" if not i else INK, BOLD if not i else REG)
            y += height
        return y

    def bar(self, y, label, value, note, color):
        self.text(42, y, label, 11, INK, BOLD)
        self.box(165, y-11, 264, 12, PALE)
        self.box(165, y-11, 264*value, 12, color)
        self.text(558, y, note, 11, color, BOLD, True)


def render(d):
    runs, n = d["runs"], d["paired"]
    rows = [x for r in runs for x in r["receipts"]]
    model = runs[0]["model"]
    m, b = d["metrics"], d["benchmark"]
    rules, forest = m["rules"], m["forest"]
    delta = forest["recall"] - rules["recall"]
    ev = [x for group in d["events"].values() for x in group]
    confirmed = sum(bool(e["document"]) for e in ev)
    pdf = Canvas(str(BASE.with_suffix(".pdf")), pagesize=(600, 840))
    pdf.setTitle("BridgeWatch | Rules and machine learning in the OT-IT lab")
    pdf.setAuthor("BridgeWatch lab")
    def page(title, section):
        return Page(pdf, title, section, d["generated"])

    p = page("Rules and machine learning in the lab", "01   /   Findings")
    p.para(124, "How often did the two detectors disagree on the same HTTP traffic? How well did a separate supervised classifier recover known anomalies in archived process telemetry?", 12)
    p.box(42, 179, 516, 92, INK)
    for x, num, label in [(58, n, "Paired HTTP requests"), (223, percent(d["ml"]/n), "HTTP ML flags"),
                          (394, f"{100*delta:+.1f} pp", "Telemetry recall gap")]:
        p.text(x, 225, num, 26, "#FFFFFF", BOLD)
        p.text(x, 248, label, 10, "#BFE7E3", BOLD)
    p.head(310, "Live HTTP checks   /   fraction flagged")
    for y, key, label, color in [(342,"rule","Policy rules",BLUE),(371,"ml","Isolation Forest",TEAL)]:
        p.bar(y, label, d[key]/n, f"{d[key]} / {n}   {percent(d[key]/n)}", color)
    p.para(405, f"Both detectors agreed on {d['agree']} requests. The console issued ordinary receipt checks. A high anomaly count here means more work for an analyst. These runs provide no estimate of attack recall.")
    p.head(485, "Archived simulator telemetry   /   anomaly recall")
    for y, a, label, color in [(518,rules,"Process rules",BLUE),(547,forest,"Random Forest",TEAL)]:
        p.bar(y, label, a["recall"], f"{a['tp']} / {a['tp']+a['fn']}   {percent(a['recall'])}", color)
    p.para(582, f"The classifier missed {forest['fn']} anomalous rows and process rules missed {rules['fn']}. The entire difference came from the flood scenario. Labels were inferred from simulator positions. These estimates apply only to that saved benchmark.")
    p.head(674, "Operational decision")
    p.para(700, "Keep HTTP anomaly scores available for triage. Require independent evidence before treating a flag as an incident. Validate thresholds on a separate set of normal runs and collect independently labeled examples before assessing detection sensitivity.")
    p.text(42, 772, f"Local experiment events in the retained feed    {len(ev)}      /      Exact Wazuh matches    {confirmed}", 10, TEAL, BOLD)
    pdf.showPage()

    p = page("Which requests entered the study?", "02   /   Live cohort")
    excluded = Counter(d["excluded"].values())
    p.para(123, f"From {len(runs)+len(d['excluded'])} saved runs, {len(runs)} completed checks supplied four paired decisions each under the same frozen baseline. " + "   /   ".join(f"{k} ({v})" for k,v in excluded.items()))
    p.head(191, "Matched observations by run")
    table = []
    for r in runs[-12:]:
        q = r["summary"]
        table.append([r["id"][:10], utc(r["started"])[-8:], r["case_id"] or "-", q["rule_flags"], q["ml_flags"],
                      q["agree"], len(d["events"][r["id"]])])
    y = p.table(208,[51,146,225,301,361,418,483],["Run prefix","UTC","Tag","Rules","ML","Agree","Events"],table,23)
    p.para(y+19, "Counts are per four requests. Events count retained local records, including observations. The tag is catalog metadata. A DNP or IT tag does not identify the protocol or demonstrate an attack. Up to 12 latest runs are shown. The JSON lists the full cohort.",10)
    p.head(588, "Evidence chain")
    both = sum(bool((x.get("packet_map") or {}).get("inbound") and x["packet_map"]["outbound"]) for x in rows)
    success = sum(x["method"] == "GET" and x["status"] == 200 for x in rows)
    p.para(615, f"The console at {rows[-1]['source']} contacted the isolated receiver at {rows[-1]['destination']} on TCP port 8080. There were {success}/{n} GET requests with status 200 and {both}/{n} two-way packet map matches. The run ID, step, endpoints and a one-second receipt tolerance identify a unique HTTP transaction. Flow and transaction IDs connect the Suricata records.")
    p.para(710, f"The policy checks method and response status. SID 9000100 records visibility. Only policy violations count toward rule flags. There were {sum(x['ml'] and x['rule'] for x in rows)} joint flags, {sum(x['ml'] and not x['rule'] for x in rows)} ML-only, {sum(x['rule'] and not x['ml'] for x in rows)} rule-only and {sum(not x['ml'] and not x['rule'] for x in rows)} joint negatives.")
    pdf.showPage()

    p = page("What drove the HTTP alert volume?", "03   /   Model diagnostics")
    p.para(121, f"Isolation Forest used {model['samples']} observations from {len(model['ids'])} distinct calibration runs, 100 trees and seed 42. The anomaly score is the negative of score_samples. Scores strictly above {model['threshold']} trigger a finding. Calibration ended at {utc(model['cutoff'])} UTC.")
    p.head(207, "Sensitivity to the cutoff")
    for i, (t, count) in enumerate(d["sensitivity"].items()):
        p.bar(241+i*28, f"Score > {float(t):.2f}", count/n, f"{count} / {n}   {percent(count/n)}", TEAL if float(t)==model["threshold"] else BLUE)
    p.para(416, "These counts reuse the original scores without retraining. A higher threshold reduces the review queue, but this sample cannot establish how many genuine threats would be missed. The deployed threshold is unchanged.",10)
    p.head(493, "Feature variation in the measured traffic")
    sizes = sorted(set(x["features"][0] for x in rows))
    groups = []
    for size in sizes[:4]:
        group = [x for x in rows if x["features"][0] == size]
        groups.append([f"{size} bytes",len(group),sum(x["ml"] for x in group),
                       f"{statistics.median(x['features'][5] for x in group):,.0f} us"])
    y=p.table(509,[52,180,287,387],["Response length","Requests","ML flags","Median elapsed"],groups,22)
    common = Counter(tuple(x["features"][1:5]) for x in rows).most_common(1)[0]
    (up, down, sent, received), count = common
    p.para(y+20, f"In {count}/{n} captures, the sensor counted {up} outbound packets ({sent} bytes) and {down} inbound packets ({received} bytes). Elapsed time ranged from {min(x['features'][5] for x in rows)} to {max(x['features'][5] for x in rows)} microseconds. The association with response length does not establish causation.",10)
    p.head(707, "Uncertainty across runs")
    lo,hi = d["bootstrap"]
    p.para(731, f"A run-level bootstrap gives a central 95% range of {percent(lo)} to {percent(hi)} for the ML flag rate. We sampled whole runs with replacement 10,000 times using seed 42. Repeated checks share one lab and baseline. This range cannot account for other environments.",10)
    pdf.showPage()

    p = page("Which telemetry errors changed?", "04   /   Archived benchmark")
    p.para(121, f"Saved simulated tank-level data contain {b['train_rows']} training rows across {len(b['train_run_ids'])} runs and {b['test_rows']} test rows across {len(b['test_run_ids'])} disjoint runs. The grouped split sampled runs within each scenario. The balanced Random Forest used 250 trees, a minimum leaf size of two and a probability cutoff of {b['threshold']}.")
    p.head(209, "Test decisions before alert suppression")
    table = []
    for k,label in [("rules","Rules"),("forest","Random Forest"),("combined","Either detector")]:
        a = m[k]
        table.append([label,a["tp"],a["fn"],a["fp"],a["tn"]] + [percent(a[j]) for j in ["precision","recall","f1","accuracy"]])
    p.table(226,[51,152,188,221,251,285,365,433,488],
            ["Detector","TP","FN","FP","TN","Precision","Recall","F1","Accuracy"],table,26,9.5)
    p.para(352, "Anomaly is the positive class. TP and FN count detected and missed anomalies. FP and TN count flagged and unflagged normal rows. Precision divides TP by all flags. Recall divides TP by all anomalies. F1 is their harmonic mean. Accuracy counts all correct classifications.",10)
    p.head(429, "Scenario breakdown")
    table=[]
    for k,label in [("benign","Benign"),("fdi","False data injection"),("flood","Flood"),("replay","Replay")]:
        matrices=[b["comparisons"][name]["scenarios"][k]["confusion_matrix"] for name in ("rules","forest","combined")]
        table.append([label, sum(matrices[0][0]),sum(matrices[0][1])] + [mm[1][0] for mm in matrices])
    p.table(445,[51,180,241,318,390,472],["Scenario","Normal","Anomaly","Rule FN","Forest FN","Either FN"],table,24,9.5)
    p.para(591, "Flagging a row whenever either detector fired gave the same counts as Random Forest alone. The test set included just 29 normal rows. Zero observed false positives gives limited information about false alarms during a full shift of benign operation.")
    p.head(674, "Limits on transfer")
    p.para(700, "The classifier uses process value, changes in value and sequence, elapsed time and window count. Repeated simulator patterns and inferred labels can inflate performance. The live HTTP detector uses a different model and feature set. Pooling the two scores would hide those differences.")
    pdf.showPage()

    p = page("Can each event be traced to Wazuh?", "05   /   Delivery and audit")
    obs=sum(e["rule_id"]==OBSERVED for e in ev)
    ml=sum(e["rule_id"]==ML_RULE for e in ev)
    p.para(123, f"The retained alert.json stream contains {len(ev)} events from {sum(bool(v) for v in d['events'].values())} eligible runs, including {obs} observations, {ml} ML findings and {len(ev)-obs-ml} other findings. The collector began forwarding new experiments after activation. Older runs remain available for paired analysis.")
    p.head(209, "Delivery stages")
    snap=d["alert_input"]
    p.table(227,[52,209,339],["Evidence","Value","What it establishes"],[
        ["Local event IDs",len(ev),"Unique event and rule pairs"],
        ["Agent input counter",snap["events"] if snap else "Unknown","Lines read since agent restart"],
        ["Agent connection",snap["agent"] if snap else "Unknown","Status at snapshot time"],
        ["Wazuh documents",confirmed,"Exact retained matches"]],26)
    if snap:
        p.para(382, f"Agent snapshot at {utc(snap['at'])} UTC. The collector reported {snap['bytes']:,} bytes and {snap['drops']} local target drops for alert.json. The indexer status was {snap['indexer']['status'].split(';')[0]}. Counters have a different start time from the event file and cannot prove delivery.",10)
    p.head(462, "Verification method")
    p.para(488, "The WSL agent watches one JSON-lines input. The dashboard queries the latest 50 ics_ids documents over 24 hours every 15 seconds. A match requires the same event ID and rule ID plus a document ID. An outage or a busy result window can leave an event unverified.")
    p.para(565, "When the manager is online, validate manager rules 100544 through 100547, confirm agent connectivity and run a fresh normal check. Compare the local event IDs with indexed data.event_id and data.rule_id. Keep historical gaps marked as unconfirmed.")
    p.head(654, "Reproduction and provenance")
    p.text(42,678,"python scripts/research_report.py     |     Python + ReportLab",10,TEAL,MONO)
    p.text(42,700,"HTTP baseline SHA-256     /     output/experiment-analysis/baseline.json",9,GREY,BOLD)
    p.text(42,716,model["sha256"],9,INK,MONO)
    p.text(42,740,"Benchmark SHA-256     /     reports/docker-comparison-v2.json",9,GREY,BOLD)
    p.text(42,756,d["benchmark_sha256"],9,INK,MONO)
    pdf.showPage()
    pdf.save()


if __name__ == "__main__":
    snapshot = collect()
    render(snapshot)
    BASE.with_suffix(".json").write_text(json.dumps(snapshot, indent=2, allow_nan=False), encoding="utf-8")
    print(BASE, snapshot["paired"], snapshot["ml"], snapshot["rule"], snapshot["bootstrap"])

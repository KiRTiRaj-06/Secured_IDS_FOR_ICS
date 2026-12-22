"""Local tests for experiment delivery and exact Wazuh matches."""
import json
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.alert_store import publish
from src import wazuh_demo
from src.experiment_alerts import Router, correlate, lines, model_events, sensor_event
from src.wazuh_reader import WazuhReader


class Routing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.eve = self.root / "experiment-sensor" / "eve-date.json"
        self.eve.parent.mkdir()
        self.run = "a" * 32
        self.feed = self.root / "alert.json"
        self.legacy = self.root / "alerts.jsonl"
        self.proof = self.root / "index.jsonl"
        self.record = dict(event_type="alert", timestamp="2026-01-01T00:00:00Z", flow_id=42,
                           src_ip="192.0.2.1", src_port=3000, dest_ip="192.0.2.2", tx_id=0,
                           http={"url": f"/receipt/{self.run}/1"},
                           alert=dict(signature_id=9000100, signature="Observed"))

    def test_checkpoint(self):
        line = json.dumps(self.record).encode() + b"\n"
        self.eve.write_bytes(line.replace(b"9000100", b"9000101"))
        router = Router(self.root)
        with self.eve.open("ab") as f:
            f.write(line[:-1])
        router.poll(self.fail)
        with self.eve.open("ab") as f:
            f.write(b"\n" + line + b"bad\n" + line.replace(b"9000100", b"9000102"))
        router.poll(lambda row: publish(self.legacy, row))
        Router(self.root).poll(self.fail)
        self.assertEqual(self.feed.read_bytes(), self.legacy.read_bytes())
        self.assertEqual([r["rule_id"] for r in lines(self.feed)], ["SURICATA-9000100", "SURICATA-9000102"])

    def test_threshold(self):
        row = dict(step=1, flow_id=42, tx_id=0, timestamp="now", source="a", destination="b",
                   ml=True, source_port=20, score=0.5)
        data = dict(receipts=[row], id=self.run, model=dict(threshold=0.5, sha256="digest"))
        self.assertFalse(list(model_events(data)))
        row["score"] = 0.6
        self.assertEqual(next(model_events(data))["rule_id"], "OT-HTTP-ML-001")
        data["exclusion"] = "Calibration run"
        self.assertFalse(list(model_events(data)))

    def test_network_endpoints(self):
        response = {**self.record, "direction": "to_client", "src_ip": "192.0.2.2",
                    "src_port": 8080, "dest_ip": "192.0.2.1", "dest_port": 3000}
        response["alert"] = {"signature_id": 9000102, "signature": "Response denied"}
        row = sensor_event(response)
        publish(self.legacy, row)
        saved = next(lines(self.legacy))
        self.assertEqual((saved["source_ip"], saved["source_port"]), ("192.0.2.1", 3000))
        self.assertEqual((saved["destination_ip"], saved["destination_port"]), ("192.0.2.2", 8080))
        self.assertEqual(saved["evidence"]["packet_source_port"], 8080)
        publish(self.legacy, {"sensor": "python-ids", "source": "simulated-outstation",
                              "source_port": None, "rule_id": "OT-RANGE-001"})
        offline = list(lines(self.legacy))[-1]
        self.assertNotIn("source_ip", offline)
        self.assertNotIn("source_port", offline)

    def test_proof(self):
        publish(self.legacy, dict(event_id="e", rule_id="r", run_id=self.run))
        reader = WazuhReader(self.proof)
        def match(event, rule):
            reader.remember(dict(checked_at=1, alerts=[dict(id="idx", data=dict(event_id=event, rule_id=rule))]))
            return correlate(self.feed, self.proof, [self.run])[self.run][0]["document"]
        self.assertIsNone(match("other", "r"))
        self.assertIsNone(match("e", "other"))
        self.assertEqual(match("e", "r"), "idx")
        self.assertEqual(match("e", "r"), "idx")
        self.assertEqual(len(list(lines(self.proof))), 3)

    def test_demo_delivery(self):
        xml = ET.parse(ROOT / "config/wazuh/local_rules.xml")
        rule = xml.find("rule[@id='100548']")
        self.assertEqual(rule.findtext("if_sid"), "100500")
        self.assertEqual(len(wazuh_demo.CASES), 6)
        for i, case in enumerate(wazuh_demo.CASES):
            row = wazuh_demo.event(case, f"validation-{i:032x}")
            for field in rule.findall("field"):
                self.assertRegex(row[field.attrib["name"]], re.compile(field.text))
            publish(self.legacy, row)
        self.assertEqual(self.feed.read_bytes(), self.legacy.read_bytes())
        self.assertEqual(len(list(lines(self.feed))), 6)
        with self.assertRaises(ValueError):
            wazuh_demo.event("unknown", "validation-" + self.run)

    def test_demo_proof(self):
        reader = WazuhReader(self.proof)
        case = next(iter(wazuh_demo.CASES))
        row = wazuh_demo.event(case, "validation-" + self.run)
        def check(manager, marker="yes"):
            hit = dict(id="document", rule=dict(id=manager), data=dict(row, synthetic=marker))
            reader.demo_status(dict(status="connected", alerts=[hit]))
            return json.loads((self.root / "wazuh-demo/status.json").read_bytes())
        for snapshot in (check("100501"), check("100548", "no")):
            self.assertIsNone(wazuh_demo.confirmation(snapshot, case, self.run))
        for manager in ("100500", "100548"):
            snapshot = check(manager)
            self.assertIsNone(wazuh_demo.confirmation(snapshot, "other", self.run))
            self.assertIsNone(wazuh_demo.confirmation(snapshot, case, "b" * 32))
            self.assertEqual(wazuh_demo.confirmation(snapshot, case, self.run)["manager"], manager)

    def test_config(self):
        rules = ET.parse(ROOT / "config/wazuh/local_rules.xml").findall("rule")
        ids = [r.attrib["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(str(i) in ids for i in range(100544, 100548)))
        location = ET.parse(ROOT / "config/wazuh/agent-localfile.xml").findtext("location")
        self.assertTrue(location.endswith("/alert.json"))


if __name__ == "__main__":
    unittest.main()

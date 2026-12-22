"""Durable observation store and MQTT publisher for the live SCADA feed."""
import json
import os
import sqlite3
from pathlib import Path
from time import sleep

PATH = Path(os.getenv("HISTORIAN_PATH", "/historian/observations.sqlite3"))


def connect():
    PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(PATH, timeout=20)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS observations (
        trace_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, observed_utc TEXT NOT NULL,
        value REAL NOT NULL, payload TEXT NOT NULL, published_utc TEXT
    )""")
    db.execute("""CREATE INDEX IF NOT EXISTS pending_observations
                  ON observations(published_utc) WHERE published_utc IS NULL""")
    return db


def record(db, event):
    with db:
        db.execute("""INSERT INTO observations(trace_id,asset_id,observed_utc,value,payload)
                      VALUES (?,?,?,?,?)""", (event["trace_id"], event["asset_id"],
                   event["timestamp"], event["value"], json.dumps(event, allow_nan=False)))


def main():
    import paho.mqtt.client as mqtt
    from .flow_evidence import receipt
    from .mqtt_security import configure_tls
    db = connect()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="site-historian")
    configure_tls(client)
    client.connect_async(os.getenv("MQTT_HOST", "mosquitto"), int(os.getenv("MQTT_PORT", "1883")))
    client.loop_start()
    try:
        while True:
            if not client.is_connected():
                sleep(1)
                continue
            row = db.execute("""SELECT trace_id,payload FROM observations
                                WHERE published_utc IS NULL ORDER BY rowid LIMIT 1""").fetchone()
            if row is None:
                sleep(0.2)
                continue
            info = client.publish(os.getenv("MQTT_TOPIC", "ot/lab/telemetry"), row[1], qos=1)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                sleep(1)
                continue
            info.wait_for_publish(timeout=5)
            if not info.is_published():
                sleep(1)
                continue
            with db:
                db.execute("""UPDATE observations SET published_utc=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                              WHERE trace_id=?""", (row[0],))
            try:
                receipt("L3-mqtt-publish", json.loads(row[1]))
            except OSError as exc:
                print(f"MQTT receipt unavailable: {exc.strerror}", flush=True)
    finally:
        client.disconnect()
        client.loop_stop()
        db.close()


if __name__ == "__main__":
    main()

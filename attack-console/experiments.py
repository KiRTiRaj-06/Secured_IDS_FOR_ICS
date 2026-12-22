"""Persist console-originated HTTP checks and the receiver's observed peer."""
import http.client
import json
import math
import logging
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4


DATABASE = Path("/var/lib/experiments/history.sqlite3")
STEPS = 4
PAGE_SIZE = 25
RECEIVER = "experiment-receiver"


@contextmanager
def database():
    with closing(sqlite3.connect(DATABASE, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def initialize():
    with database() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS experiments (
                id TEXT PRIMARY KEY, case_id TEXT, title TEXT NOT NULL, notes TEXT NOT NULL,
                status TEXT NOT NULL, started REAL NOT NULL, ended REAL, console_ip TEXT NOT NULL,
                error TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS one_active
                ON experiments(status) WHERE status='running';
            CREATE TABLE IF NOT EXISTS receipts (
                experiment_id TEXT NOT NULL, step INTEGER NOT NULL, sent REAL NOT NULL,
                received REAL NOT NULL, latency_ms REAL NOT NULL, source TEXT NOT NULL,
                source_port INTEGER NOT NULL, destination TEXT NOT NULL,
                PRIMARY KEY(experiment_id, step)
            );
        """)
        for table, name, declaration in (
            ("experiments", "mode", "TEXT NOT NULL DEFAULT 'normal'"),
            ("receipts", "destination_port", "INTEGER"),
            ("receipts", "receiver_status", "INTEGER"),
        ):
            if name not in {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
        db.execute("""UPDATE experiments SET status='interrupted', ended=?,
                      error='Console restarted before completion.' WHERE status='running'""",
                   (time.time(),))


def history(before):
    with database() as db:
        rows = db.execute("""
            SELECT e.rowid AS cursor, e.*, (SELECT count(*) FROM receipts r
                WHERE r.experiment_id=e.id) AS completed
            FROM experiments e WHERE e.rowid < ? ORDER BY e.rowid DESC LIMIT ?
        """, (before, PAGE_SIZE + 1)).fetchall()
        return {"items": [dict(row) for row in rows[:PAGE_SIZE]], "more": len(rows) > PAGE_SIZE}


def detail(run_id):
    with database() as db:
        db.execute("BEGIN")
        row = db.execute("SELECT * FROM experiments WHERE id=?", (run_id,)).fetchone()
        if not row:
            return None
        receipts = db.execute("SELECT * FROM receipts WHERE experiment_id=? ORDER BY step",
                              (run_id,)).fetchall()
        return dict(row, receipts=[dict(item) for item in receipts], steps=STEPS)


def get_receipt(run_id, step, console_ip, mode):
    # The only peer is the dedicated Compose service. Ignore proxies and redirects.
    started = time.monotonic()
    sent = time.time()
    with closing(http.client.HTTPConnection(RECEIVER, 8080, timeout=2,
                                             source_address=(console_ip, 0))) as conn:
        conn.connect()
        address, port = conn.sock.getsockname()
        peer, dest_port = conn.sock.getpeername()[:2]
        headers = {"X-Lab-Receipt-Test": "deny"} if mode == "denied-receipt" else {}
        conn.request("GET", f"/receipt/{run_id}/{step}", headers=headers)
        response = conn.getresponse()
        status = response.status
        if status != (403 if mode == "denied-receipt" else 200):
            raise ValueError("Unexpected HTTP response")
        receipt = json.loads(response.read(1024))
    latency = round((time.monotonic() - started) * 1000, 2)
    expected = {"id": run_id, "step": step, "source": address, "source_port": port,
                "destination": peer, "destination_port": dest_port}
    if not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in expected.items()):
        raise ValueError("Receiver identity mismatch")
    received = receipt.get("received")
    if not isinstance(received, (float, int)) or not math.isfinite(received):
        raise ValueError("Invalid receipt time")
    return run_id, step, sent, received, latency, address, port, peer, dest_port, status


class Experiments:
    """One short check at a time. A stop request prevents further connections."""

    def __init__(self):
        initialize()
        self.lock = threading.Lock()
        self.active = None
        self.stop = threading.Event()

    def start(self, case, notes, console_ip, mode="normal"):
        with self.lock:
            if self.active:
                return None
            run_id = uuid4().hex
            with database() as db:
                db.execute("""INSERT INTO experiments
                              (id,case_id,title,notes,status,started,console_ip,mode)
                              VALUES (?,?,?,?,'running',?,?,?)""",
                           (run_id, case.get("id"), case.get("title", "Network visibility"),
                            notes, time.time(), console_ip, mode))
            self.stop.clear()
            self.active = run_id
            worker = threading.Thread(target=self.run, args=(run_id, console_ip, mode), daemon=True)
            try:
                worker.start()
            except RuntimeError:
                self.finish(run_id, "failed", "Could not start the check.")
            return run_id

    def cancel(self, run_id):
        with self.lock:
            if run_id != self.active:
                return False
            self.stop.set()
            return True

    def finish(self, run_id, status, error=None):
        try:
            with database() as db:
                db.execute("UPDATE experiments SET status=?, ended=?, error=? WHERE id=?",
                           (status, time.time(), error, run_id))
        finally:
            self.active = None

    def run(self, run_id, console_ip, mode):
        error = None
        try:
            for step in range(1, STEPS + 1):
                if self.stop.wait(2 if step > 1 else 0):
                    break
                values = get_receipt(run_id, step, console_ip, mode)
                with database() as db:
                    db.execute("""INSERT INTO receipts (experiment_id,step,sent,received,latency_ms,
                                  source,source_port,destination,destination_port,receiver_status)
                                  VALUES (?,?,?,?,?,?,?,?,?,?)""", values)
        except (OSError, ValueError, http.client.HTTPException):
            error = "Could not verify the receiver's HTTP receipt. Check receiver health and network membership."
        except sqlite3.Error:
            error = "Could not save a receipt. Check the experiment history volume."
        except Exception:
            logging.exception("Unexpected error during experiment %s", run_id)
            error = "An unexpected error interrupted this check."
        finally:
            with self.lock:
                status = "stopped" if self.stop.is_set() else "completed"
                self.finish(run_id, "failed" if error else status, error)

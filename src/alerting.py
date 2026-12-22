"""Shared JSON Lines alert writer used by all project detection components."""

from __future__ import annotations

import json
import ipaddress
import os
import socket
from uuid import uuid4
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any


@lru_cache(maxsize=1)
def attack_mappings() -> dict[str, dict[str, Any]]:
    path = Path(os.getenv("ATTACK_MAPPING_PATH", Path(__file__).resolve().parents[1] / "config" / "attack-mapping.json"))
    if not path.is_file():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    rules = value.get("rules", {}) if isinstance(value, dict) else {}
    return {str(rule_id): rule for rule_id, rule in rules.items() if isinstance(rule, dict)}


def network_fields(alert):
    """Preserve measured endpoints as typed, searchable fields."""
    for side in ("source", "destination"):
        address = alert.get(side + "_ip") or alert.get(side)
        try:
            if not isinstance(address, str):
                raise ValueError("Missing address")
            alert[side + "_ip"] = str(ipaddress.ip_address(address))
        except (ValueError, TypeError):
            alert.pop(side + "_ip", None)
        name = side + "_port"
        port = alert.get(name)
        if isinstance(port, str) and port.isascii() and port.isdecimal() and len(port) <= 5:
            port = int(port)
        if type(port) is int and 0 < port <= 65535:
            alert[name] = port
        else:
            alert.pop(name, None)
    if isinstance(alert.get("transport"), str):
        alert["transport"] = alert["transport"].lower()
    return alert


def append_alert(path: Path, alert: dict[str, Any]) -> None:
    alert.setdefault("event_id", uuid4().hex)
    network_fields(alert)
    payload = json.dumps(alert, separators=(",", ":")).encode() + b"\n"
    endpoint = os.getenv("ALERT_SOCKET")
    if endpoint:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as transport:
                transport.settimeout(1)
                transport.sendto(payload, endpoint)
        except OSError as exc:
            print(f"Local alert delivery failed: {exc.strerror}", flush=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab") as stream:
        stream.write(payload)


def write_alert(
    path: Path,
    *,
    sensor: str,
    rule_id: str,
    severity: str,
    evidence: dict[str, Any],
    event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event = event or {}
    alert: dict[str, Any] = {
        "schema_version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": event.get("run_id"),
        "sensor": sensor,
        "source": event.get("source"),
        "destination": event.get("destination"),
        "protocol": event.get("protocol"),
        "scenario": event.get("scenario"),
        "point": event.get("point"),
        "asset_id": event.get("asset_id"),
        "rule_id": rule_id,
        "severity": severity,
        "evidence": evidence,
    }
    for field in ("source_ip", "destination_ip", "source_port", "destination_port", "transport"):
        if event.get(field) is not None:
            alert[field] = event[field]
    mapping = attack_mappings().get(rule_id)
    if mapping:
        alert["attack_technique"] = mapping
    append_alert(path, alert)
    return alert

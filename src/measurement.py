"""Source observation time and receipt time are separate clocks."""
from datetime import datetime
from time import time


def epoch(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.tzinfo else None
    except (ValueError, TypeError, AttributeError, OverflowError, OSError):
        return None


def sample_epoch(event):
    return epoch(event.get("sample_time" if event.get("source") == "dnp3-outstation" else "timestamp"))


def quality(event, receipt_age=0, progress_age=0, limit=15):
    sample = sample_epoch(event)
    age = time() - sample if sample is not None else None
    field = event.get("source") == "dnp3-outstation"
    poll = epoch(event.get("timestamp"))
    if age is None or poll is None or (field and (not event.get("process_session")
            or not event.get("process_sequence") or not event.get("trace_id"))):
        state = "unknown"
    elif age < -2 or poll > time() + 2 or poll < sample - 2:
        state = "clock skew"
    elif age > limit:
        state = "old observation"
    elif receipt_age > limit:
        state = "no recent receipt"
    elif progress_age > 10:
        state = "stalled"
    else:
        state = "fresh"
    return {"fresh": state == "fresh", "quality": state,
            "age_seconds": round(receipt_age, 1),
            "sample_age_seconds": round(age, 1) if age is not None else None}


def advances(event, current):
    """Keep backfill in history. A repeated poll cannot refresh a sample."""
    if not quality(event)["fresh"]:
        return False
    if not current or sample_epoch(current) is None:
        return True
    if sample_epoch(event) <= sample_epoch(current):
        return False
    if (event.get("process_session") == current.get("process_session")
            and (event.get("process_session") or event.get("run_id") == current.get("run_id"))):
        seq = "process_sequence" if event.get("source") == "dnp3-outstation" else "sequence"
        return event.get(seq, 0) > current.get(seq, 0)
    return True

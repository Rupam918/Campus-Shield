from datetime import datetime, timezone
def utcnow() -> datetime:
    """Naive UTC 'now' (all timestamps in the DB are naive UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

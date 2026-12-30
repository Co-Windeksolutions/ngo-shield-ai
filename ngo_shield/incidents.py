"""Transactional status changes for saved incidents."""

import psycopg


VALID_STATUSES = frozenset({"new", "investigating", "resolved"})


def change_status(database_url: str, alert_key: str, old: str, new: str) -> bool:
    """Change status only if it still matches ``old``, recording the transition."""
    if old not in VALID_STATUSES or new not in VALID_STATUSES or old == new:
        raise ValueError("status transition must use two different valid statuses")

    with psycopg.connect(database_url) as connection:
        changed = connection.execute(
            """UPDATE alerts
               SET status = %s
               WHERE alert_key = %s AND status = %s
               RETURNING alert_key""",
            (new, alert_key, old),
        ).fetchone()
        if changed is None:
            return False
        connection.execute(
            """INSERT INTO alert_status_history (alert_key, old_status, new_status)
               VALUES (%s, %s, %s)""",
            (alert_key, old, new),
        )
    return True

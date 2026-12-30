CREATE TABLE IF NOT EXISTS events (
    line_hash CHAR(64) PRIMARY KEY,
    line_id BIGINT NOT NULL,
    time TIMESTAMPTZ NOT NULL,
    host TEXT NOT NULL,
    program TEXT NOT NULL DEFAULT '',
    pid TEXT,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'authentication_failed', 'authentication_success', 'account_change'
    )),
    "user" TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    raw_text TEXT NOT NULL
);

ALTER TABLE events ADD COLUMN IF NOT EXISTS program TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN IF NOT EXISTS pid TEXT;

CREATE INDEX IF NOT EXISTS events_line_id_idx ON events (line_id);
CREATE INDEX IF NOT EXISTS events_time_idx ON events (time);

CREATE TABLE IF NOT EXISTS alerts (
    alert_key CHAR(64) PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alert_evidence (
    alert_key CHAR(64) NOT NULL REFERENCES alerts(alert_key) ON DELETE CASCADE,
    line_hash CHAR(64) NOT NULL REFERENCES events(line_hash) ON DELETE CASCADE,
    PRIMARY KEY (alert_key, line_hash)
);

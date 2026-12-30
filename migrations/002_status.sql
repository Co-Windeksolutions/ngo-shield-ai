ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'new';

UPDATE alerts SET status = 'new' WHERE status IS NULL;
ALTER TABLE alerts ALTER COLUMN status SET DEFAULT 'new';
ALTER TABLE alerts ALTER COLUMN status SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'alerts_status_check'
          AND conrelid = 'alerts'::regclass
    ) THEN
        ALTER TABLE alerts
            ADD CONSTRAINT alerts_status_check
            CHECK (status IN ('new', 'investigating', 'resolved'));
    END IF;
END;
$$;

CREATE TABLE IF NOT EXISTS alert_status_history (
    alert_key CHAR(64) NOT NULL,
    old_status TEXT NOT NULL CHECK (old_status IN ('new', 'investigating', 'resolved')),
    new_status TEXT NOT NULL CHECK (new_status IN ('new', 'investigating', 'resolved')),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (old_status <> new_status)
);

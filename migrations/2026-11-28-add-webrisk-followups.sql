-- Web Risk submission operation tracking. The operation state is authoritative:
-- SUCCEEDED means the URI was added to a Safe Browsing blocklist, CLOSED means
-- no action was taken, and RUNNING/FAILED/CANCELLED are the other outcomes.
CREATE TABLE IF NOT EXISTS webrisk_report_followups
(
    followup_id              BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    operation_name           TEXT NOT NULL UNIQUE,
    operation_state          TEXT,
    operation_done           BOOLEAN NOT NULL DEFAULT FALSE,
    operation_create_time    TIMESTAMPTZ,
    operation_update_time    TIMESTAMPTZ,
    operation_completed_at   TIMESTAMPTZ,
    operation_result         JSONB,
    operation_metadata       JSONB,
    operation_threat_types   TEXT[] NOT NULL DEFAULT '{}',
    listed_at                TIMESTAMPTZ,
    closed_at                TIMESTAMPTZ,
    closed_reason            TEXT,
    safe_browsing_flagged_at TIMESTAMPTZ,
    safe_browsing_checked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_state
    ON webrisk_report_followups (operation_state);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_threat_types
    ON webrisk_report_followups USING GIN (operation_threat_types);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_safe_browsing
    ON webrisk_report_followups (safe_browsing_flagged_at)
    WHERE safe_browsing_flagged_at IS NOT NULL;

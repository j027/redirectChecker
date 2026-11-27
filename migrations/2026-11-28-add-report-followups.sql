-- Per-report follow-up tracking. The report_submissions table remains the
-- append-only ledger of what we sent; these tables track what the provider did
-- with that specific submission afterwards.
CREATE TABLE IF NOT EXISTS report_followups
(
    id                   BIGSERIAL PRIMARY KEY,
    report_submission_id BIGINT      NOT NULL UNIQUE
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    channel              TEXT        NOT NULL,
    origin               TEXT        NOT NULL DEFAULT 'other',
    url                  TEXT        NOT NULL,
    status               TEXT        NOT NULL DEFAULT 'active',
    reported_at          TIMESTAMPTZ NOT NULL,
    expires_at           TIMESTAMPTZ NOT NULL,
    next_check_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    check_count          INTEGER     NOT NULL DEFAULT 0,
    first_checked_at     TIMESTAMPTZ,
    last_checked_at      TIMESTAMPTZ,
    last_success_at      TIMESTAMPTZ,
    consecutive_errors   INTEGER     NOT NULL DEFAULT 0,
    last_error           TEXT,
    last_state           TEXT,
    last_state_at        TIMESTAMPTZ,
    first_flagged_at     TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT report_followups_status_check
        CHECK (status IN ('active', 'expired', 'archived', 'not_found', 'failed')),
    CONSTRAINT report_followups_origin_check
        CHECK (origin IN ('redirect_checker', 'hunter', 'other'))
);

CREATE INDEX IF NOT EXISTS idx_report_followups_due
    ON report_followups (next_check_at)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_report_followups_channel_time
    ON report_followups (channel, reported_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_followups_origin_time
    ON report_followups (origin, reported_at DESC);

-- Netcraft-specific detail for a follow-up row.
CREATE TABLE IF NOT EXISTS netcraft_report_followups
(
    followup_id             BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    submission_uuid         TEXT NOT NULL UNIQUE,
    submitter_email         TEXT,
    provider_submitted_at   TIMESTAMPTZ,
    submission_state        TEXT,
    submission_state_at     TIMESTAMPTZ,
    url_state               TEXT,
    url_state_at            TIMESTAMPTZ,
    first_suspicious_at     TIMESTAMPTZ,
    first_malicious_at      TIMESTAMPTZ,
    flag_time_source        TEXT,
    already_flagged_at      TIMESTAMPTZ,
    credited                BOOLEAN NOT NULL DEFAULT FALSE,
    credited_at             TIMESTAMPTZ,
    credit_source           TEXT,
    provider_tags           JSONB NOT NULL DEFAULT '[]'::jsonb,
    tag_names               TEXT[] NOT NULL DEFAULT '{}',
    url_classification_reason TEXT,
    takedown_state          TEXT,
    takedown_state_at       TIMESTAMPTZ,
    takedown_url_id         TEXT,
    takedown_link           TEXT,
    incident_report_url     TEXT,
    first_takedown_seen_at  TIMESTAMPTZ,
    takedown_resolved_at    TIMESTAMPTZ,
    takedown_time_source    TEXT,
    last_submission_payload JSONB,
    last_url_payload        JSONB
);

CREATE INDEX IF NOT EXISTS idx_netcraft_followups_tag_names
    ON netcraft_report_followups USING GIN (tag_names);

-- Append-only transition history. Rows are written only when a state actually
-- changes, not on every poll.
CREATE TABLE IF NOT EXISTS report_followup_events
(
    id          BIGSERIAL PRIMARY KEY,
    followup_id BIGINT NOT NULL
        REFERENCES report_followups (id) ON DELETE CASCADE,
    channel     TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    from_value  TEXT,
    to_value    TEXT,
    occurred_at TIMESTAMPTZ,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    dedupe_key  TEXT NOT NULL,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb,

    UNIQUE (followup_id, dedupe_key)
);

CREATE INDEX IF NOT EXISTS idx_report_followup_events_followup
    ON report_followup_events (followup_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_followup_events_channel_type
    ON report_followup_events (channel, event_type, observed_at DESC);

-- Evidence retained for redirect-checker reports. Files live on disk; this
-- table stores the audit link between a report submission and its artifacts.
CREATE TABLE IF NOT EXISTS report_evidence
(
    id                   BIGSERIAL PRIMARY KEY,
    report_submission_id BIGINT NOT NULL
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    kind                 TEXT NOT NULL,
    sha256               TEXT NOT NULL,
    path                 TEXT NOT NULL,
    mime_type            TEXT,
    bytes                BIGINT,
    captured_at          TIMESTAMPTZ NOT NULL,
    metadata             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (report_submission_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_report_evidence_sha
    ON report_evidence (sha256);

-- Candidates for a provider misclassification issue. Nothing is submitted
-- automatically in v1; the review command approves or rejects each candidate.
CREATE TABLE IF NOT EXISTS report_issue_candidates
(
    id                   BIGSERIAL PRIMARY KEY,
    channel              TEXT NOT NULL,
    followup_id          BIGINT NOT NULL
        REFERENCES report_followups (id) ON DELETE CASCADE,
    report_submission_id BIGINT NOT NULL
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    submission_uuid      TEXT NOT NULL,
    url                  TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'candidate',
    reason               TEXT,
    evidence             JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload              JSONB,
    response             JSONB,
    submitted_at         TIMESTAMPTZ,
    resolved_at          TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT report_issue_candidates_status_check
        CHECK (status IN ('candidate', 'submitted', 'rejected', 'failed', 'resolved', 'no_effect')),
    UNIQUE (channel, submission_uuid, url)
);

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_status
    ON report_issue_candidates (status, created_at);

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_followup
    ON report_issue_candidates (followup_id, created_at DESC);

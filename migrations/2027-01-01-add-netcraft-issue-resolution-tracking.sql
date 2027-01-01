-- Track Netcraft GET /api/v3/submission/{uuid}/issues resolution state directly
-- on report_issue_candidates so appeals distinguish open vs. overturned vs.
-- explicitly declined by Netcraft.

ALTER TABLE report_issue_candidates
    ADD COLUMN IF NOT EXISTS netcraft_issue_checked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS netcraft_issue_resolved_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS netcraft_issue_url_state TEXT,
    ADD COLUMN IF NOT EXISTS netcraft_issue JSONB;

ALTER TABLE report_issue_candidates
    DROP CONSTRAINT IF EXISTS report_issue_candidates_status_check;

ALTER TABLE report_issue_candidates
    ADD CONSTRAINT report_issue_candidates_status_check
        CHECK (status IN (
            'candidate',
            'in_review',
            'submitted',
            'rejected',
            'failed',
            'resolved',
            'no_effect',
            'netcraft_declined'
        ));

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_open_sync
    ON report_issue_candidates (netcraft_issue_checked_at ASC NULLS FIRST, id ASC)
    WHERE channel = 'netcraft' AND status = 'submitted';

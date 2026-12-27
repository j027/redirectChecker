-- Support agent-assisted and human review workflows on report_issue_candidates
-- with atomic in_review claiming, reviewer attribution, and review notes.

ALTER TABLE report_issue_candidates
    ADD COLUMN IF NOT EXISTS reviewer_type TEXT,
    ADD COLUMN IF NOT EXISTS reviewer_notes TEXT;

ALTER TABLE report_issue_candidates
    DROP CONSTRAINT IF EXISTS report_issue_candidates_status_check;

ALTER TABLE report_issue_candidates
    ADD CONSTRAINT report_issue_candidates_status_check
        CHECK (status IN ('candidate', 'in_review', 'submitted', 'rejected', 'failed', 'resolved', 'no_effect'));

ALTER TABLE report_issue_candidates
    DROP CONSTRAINT IF EXISTS report_issue_candidates_reviewer_type_check;

ALTER TABLE report_issue_candidates
    ADD CONSTRAINT report_issue_candidates_reviewer_type_check
        CHECK (reviewer_type IS NULL OR reviewer_type IN ('agent', 'human'));

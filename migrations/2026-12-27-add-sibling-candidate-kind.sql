-- Distinguish DOM-extracted sibling domains from directly exposed origin IPs
-- inside sibling_domain_candidates.

ALTER TABLE sibling_domain_candidates
    ADD COLUMN IF NOT EXISTS candidate_kind TEXT NOT NULL DEFAULT 'dom_sibling';

ALTER TABLE sibling_domain_candidates
    DROP CONSTRAINT IF EXISTS sibling_domain_candidates_kind_check;

ALTER TABLE sibling_domain_candidates
    ADD CONSTRAINT sibling_domain_candidates_kind_check
        CHECK (candidate_kind IN ('dom_sibling', 'origin_ip'));

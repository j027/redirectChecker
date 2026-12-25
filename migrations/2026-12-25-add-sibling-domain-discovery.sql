-- Add sibling-domain provenance columns to redirect_destinations and a
-- persistent throttled verification queue for sibling domains discovered in
-- confirmed scam DOM scripts.
ALTER TABLE redirect_destinations
    ADD COLUMN IF NOT EXISTS discovery_source TEXT NOT NULL DEFAULT 'redirect',
    ADD COLUMN IF NOT EXISTS discovered_from_destination_id INTEGER REFERENCES redirect_destinations (id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_redirect_destinations_discovery_source
    ON redirect_destinations (redirect_id, discovery_source, last_seen DESC);

CREATE TABLE IF NOT EXISTS sibling_domain_candidates
(
    id                      BIGSERIAL PRIMARY KEY,
    hostname                TEXT        UNIQUE NOT NULL,
    candidate_url           TEXT        NOT NULL,
    source_redirect_id      INTEGER     NOT NULL REFERENCES redirects (id) ON DELETE CASCADE,
    source_destination_id   INTEGER     REFERENCES redirect_destinations (id) ON DELETE SET NULL,
    source_hostname         TEXT        NOT NULL,
    status                  TEXT        NOT NULL DEFAULT 'pending',
    status_detail           TEXT,
    attempts                INTEGER     NOT NULL DEFAULT 0,
    promoted_destination_id INTEGER     REFERENCES redirect_destinations (id) ON DELETE SET NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    checked_at              TIMESTAMPTZ,

    CONSTRAINT sibling_domain_candidates_status_check
        CHECK (status IN ('pending', 'scam', 'clean', 'dead', 'already_known', 'skipped', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_sibling_candidates_pending
    ON sibling_domain_candidates (created_at ASC)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_sibling_candidates_checked
    ON sibling_domain_candidates (status, checked_at DESC)
    WHERE checked_at IS NOT NULL;

-- Track recursive sibling discovery depth on sibling_domain_candidates.
-- Primary redirect scams enqueue siblings at depth=1; verified promoted
-- sibling scams may recursively enqueue newly discovered siblings up to
-- config.siblingDiscovery.maxDepth (default 5).

ALTER TABLE sibling_domain_candidates
    ADD COLUMN IF NOT EXISTS depth INTEGER NOT NULL DEFAULT 1;
